from __future__ import annotations

"""Dual-role capture guard.

This is not another hunter. It is a deterministic quality governor for the
capture phase. ALIS can only prove ownership/access-control issues when the
same high-value surfaces are represented for attacker and victim. This module
computes role balance, paired high-value families/routes and a compact capture
playbook for the next run.
"""

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.loader import load_dir

HIGH_VALUE_FAMILIES = {
    "graphql": ("graphql",),
    "session": ("session", "oauth", "token", "login", "validate", "mfa", "2fa"),
    "kyc": ("kyc", "identity", "verification", "document"),
    "wallet": ("wallet", "balance", "asset", "white-list", "whitelist"),
    "withdraw": ("withdraw", "payout", "beneficiar"),
    "deposit": ("deposit",),
    "transaction": ("transaction", "activity", "ledger"),
    "account": ("account", "profile", "settings", "user"),
    "affiliate": ("affiliate", "referral", "commission"),
}

STATIC_HINTS = ("/_next/static/", "/static/", "/cdn-cgi/rum", ".js", ".css", ".png", ".jpg", ".svg", ".woff")


def _norm_route(url: str) -> str:
    p = urlparse(url)
    host = (p.hostname or "").lower()
    path = p.path or "/"
    # Keep page/API path, discard cache/query noise. GraphQL is paired by endpoint.
    return f"{host}{path}".lower().rstrip("/") or host


def _family(url: str, method: str = "") -> str:
    low = f"{method} {url}".lower()
    if any(x in low for x in STATIC_HINTS):
        return "noise"
    for fam, needles in HIGH_VALUE_FAMILIES.items():
        if any(n in low for n in needles):
            return fam
    return "general"


def _read_summary(input_dir: Path) -> dict[str, Any]:
    try:
        return json.loads((input_dir / "_capture_summary.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


@dataclass
class PairedCaptureGuardResult:
    generated_at: float
    verdict: str
    score: int
    roles: dict[str, int]
    route_pairs: int
    high_value_pairs: int
    role_balance: float
    family_coverage: dict[str, dict[str, int]] = field(default_factory=dict)
    missing_role_families: list[dict[str, Any]] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    next_capture_plan: list[str] = field(default_factory=list)


def run_paired_capture_guard(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> PairedCaptureGuardResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    roles = {"attacker": 0, "victim": 0}
    routes: dict[str, set[str]] = {}
    family_roles: dict[str, dict[str, int]] = {fam: {"attacker": 0, "victim": 0} for fam in HIGH_VALUE_FAMILIES}
    family_roles["general"] = {"attacker": 0, "victim": 0}
    family_roles["noise"] = {"attacker": 0, "victim": 0}

    for e in load_dir(input_dir):
        role = getattr(e.role, "value", str(e.role))
        if role not in roles:
            continue
        roles[role] += 1
        method = getattr(e, "method", "") or ""
        fam = _family(e.url, method)
        family_roles.setdefault(fam, {"attacker": 0, "victim": 0})[role] += 1
        if fam != "noise":
            key = f"{method.upper()} {_norm_route(e.url)}"
            routes.setdefault(key, set()).add(role)

    route_pairs = sum(1 for rs in routes.values() if {"attacker", "victim"}.issubset(rs))
    high_value_pairs = 0
    missing: list[dict[str, Any]] = []
    for fam, counts in sorted(family_roles.items()):
        if fam in {"noise", "general"}:
            continue
        a = counts.get("attacker", 0); v = counts.get("victim", 0)
        if a and v:
            high_value_pairs += 1
        elif a or v:
            missing.append({"family": fam, "attacker": a, "victim": v, "missing": "attacker" if not a else "victim"})

    mx = max(roles.values()) if roles else 0
    mn = min(roles.values()) if roles else 0
    balance = (mn / mx) if mx else 0.0
    blockers: list[str] = []
    warnings: list[str] = []
    if not roles.get("attacker") or not roles.get("victim"):
        blockers.append(f"missing_dual_role: roles={roles}")
    if route_pairs < 3:
        blockers.append(f"low_route_pairing: paired_routes={route_pairs}")
    if high_value_pairs < 2:
        warnings.append(f"low_high_value_pairing: high_value_pairs={high_value_pairs}")
    if balance < 0.35:
        warnings.append(f"role_imbalance: balance={balance:.2f} roles={roles}")

    plan = [
        "Open the same high-value screen in ATTACKER, then the same screen in VICTIM before moving on.",
        "Minimum paired route set: settings, sessions/security, account activity, wallet overview, deposit, withdraw, KYC start, GraphQL-backed action.",
        "Do not close either Chrome window until capture has finalized and analysis starts.",
    ]
    for row in missing[:8]:
        plan.append(f"Pair missing family `{row['family']}` for role `{row['missing']}`.")

    score = 100
    score -= 35 if any(x.startswith("missing_dual_role") for x in blockers) else 0
    score -= min(25, max(0, 3 - route_pairs) * 8)
    score -= min(20, len(missing) * 3)
    score -= 12 if balance < 0.35 else 0
    score = max(0, score)
    verdict = "PAIRING_READY" if not blockers and score >= 75 else "NEED_PAIRED_CAPTURE"
    res = PairedCaptureGuardResult(time.time(), verdict, score, roles, route_pairs, high_value_pairs, balance, family_roles, missing, blockers, warnings, plan)
    payload = asdict(res)
    (reports_dir / "PAIRED_CAPTURE_GUARD.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Paired Capture Guard", "", f"- verdict: **{verdict}**", f"- score: **{score}/100**", f"- roles: `{roles}`", f"- paired routes: **{route_pairs}**", f"- high-value family pairs: **{high_value_pairs}**", f"- role balance: **{balance:.2f}**", "", "## Blockers"]
    lines += [f"- {b}" for b in blockers] or ["- none"]
    lines += ["", "## Warnings"] + ([f"- {w}" for w in warnings] or ["- none"])
    lines += ["", "## Next capture plan"] + [f"- {x}" for x in plan]
    (reports_dir / "PAIRED_CAPTURE_GUARD.md").write_text("\n".join(lines), encoding="utf-8")
    return res
