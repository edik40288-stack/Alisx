from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir
from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths

STATE_HINTS = {
    "identity_security": ("profile", "security", "session", "mfa", "password", "email", "privacy"),
    "kyc": ("kyc", "verification", "identity", "document", "status"),
    "wallet_accounting": ("wallet", "balance", "transaction", "withdraw", "deposit", "account", "fee"),
    "affiliate_referral": ("affiliate", "referral", "commission", "payout", "slug"),
    "developer_api": ("api key", "api_key", "developer", "oauth", "client_id", "webhook", "token", "scope"),
    "org_team": ("org", "team", "role", "invite", "member", "permission", "admin"),
    "billing_subscription": ("billing", "subscription", "invoice", "payment", "plan"),
}

ROLE_STATES = [
    "attacker:user", "victim:user", "owner", "member", "invited", "removed", "free", "paid", "unverified", "verified", "api_key_owner", "billing_viewer",
]


@dataclass
class StateCell:
    family: str
    role: str
    observed: bool
    endpoints: list[str] = field(default_factory=list)
    evidence_markers: list[str] = field(default_factory=list)
    missing_for_chain: list[str] = field(default_factory=list)
    priority: int = 0


@dataclass
class AccountStateMatrixResult:
    cells: list[StateCell]
    paired_families: list[str]
    missing_pairs: list[str]
    recommended_capture_plan: list[str]


class AccountStateMatrix:
    """Role/state readiness matrix for mature-platform chains."""

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> None:
        self.input_dir = Path(input_dir); self.reports_dir = Path(reports_dir); self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> AccountStateMatrixResult:
        envs = load_dir(self.input_dir) if self.input_dir.exists() else []
        by_family_role: dict[tuple[str, str], StateCell] = {}
        family_roles: dict[str, set[str]] = {}
        for e in envs:
            blob = " ".join([e.url.lower(), str(e.body)[:2000].lower(), str(e.response_body)[:4000].lower()])
            families = [fam for fam, hints in STATE_HINTS.items() if any(h in blob for h in hints)] or ["general"]
            ep = f"{e.method.upper()} {normalize_endpoint(e.url)}"
            for fam in families:
                key = (fam, e.role.value)
                cell = by_family_role.setdefault(key, StateCell(fam, e.role.value, True))
                if ep not in cell.endpoints and len(cell.endpoints) < 12:
                    cell.endpoints.append(ep)
                sp = sensitive_paths(e.response_body)
                for m in sp[:8]:
                    if m not in cell.evidence_markers:
                        cell.evidence_markers.append(m)
                cell.priority += 10 + min(20, len(sp) * 2)
                family_roles.setdefault(fam, set()).add(e.role.value)
        paired = sorted([fam for fam, roles in family_roles.items() if {"attacker", "victim"}.issubset(roles)])
        missing = []
        for fam in STATE_HINTS:
            roles = family_roles.get(fam, set())
            if roles and not {"attacker", "victim"}.issubset(roles):
                missing.append(f"{fam}: missing {'victim' if 'victim' not in roles else 'attacker'} paired flow")
        for cell in by_family_role.values():
            if cell.family not in paired:
                cell.missing_for_chain.append("paired attacker/victim flow for same family")
            if not cell.evidence_markers:
                cell.missing_for_chain.append("private/semantic markers for proof contract")
        capture_plan = []
        for fam in ("identity_security", "kyc", "wallet_accounting", "affiliate_referral", "developer_api", "org_team", "billing_subscription"):
            if fam not in paired:
                capture_plan.append(f"Open the same {fam} screens in attacker and victim, then stop capture.")
        res = AccountStateMatrixResult(sorted(by_family_role.values(), key=lambda c: c.priority, reverse=True), paired, missing, capture_plan[:10])
        self.write(res)
        return res

    def write(self, res: AccountStateMatrixResult) -> None:
        (self.reports_dir / "ACCOUNT_STATE_MATRIX.json").write_text(json.dumps(asdict(res), indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — Account State Matrix", "", "Role/state readiness for mature platform proof chains.", "", "## Paired families"] + [f"- {x}" for x in res.paired_families]
        if res.missing_pairs:
            lines += ["", "## Missing pairs"] + [f"- {x}" for x in res.missing_pairs]
        lines += ["", "## Recommended capture plan"] + [f"- {x}" for x in res.recommended_capture_plan]
        lines += ["", "## Cells"]
        for c in res.cells[:60]:
            lines += [f"### {c.family} / {c.role}", f"- priority: **{c.priority}**", f"- endpoints: {len(c.endpoints)}", f"- markers: `{', '.join(c.evidence_markers[:8])}`", f"- missing: {', '.join(c.missing_for_chain) if c.missing_for_chain else 'ready'}", ""]
        (self.reports_dir / "ACCOUNT_STATE_MATRIX.md").write_text("\n".join(lines), encoding="utf-8")


def run_account_state_matrix(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> AccountStateMatrixResult:
    return AccountStateMatrix(input_dir, reports_dir).run()
