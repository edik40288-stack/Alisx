from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.loader import load_dir


@dataclass
class AccountStateTask:
    task_id: str
    profile: str
    role: str
    desired_state: str
    purpose: str
    priority: int
    safe_steps: list[dict[str, Any]]
    proof_contracts: list[str]
    needed_from_user: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class AccountStatePlan:
    plan_id: str
    target_profile: str
    priority: int
    tasks: list[AccountStateTask]
    coverage_debt: list[str]
    notes: list[str]


STATE_STEP_TEMPLATES = {
    "empty_account": ["open profile", "open settings", "open security", "open sessions"],
    "app_created": ["open developer portal", "open apps", "open API keys without revealing secrets"],
    "key_created_or_revoked": ["open API key list", "open revoked/limited state if already exists", "do not create privileged key automatically"],
    "slug_or_referral_created": ["open affiliate/referral", "open stats", "open referral profile"],
    "paid_or_trial": ["open billing/subscription", "open invoice list", "open plan details"],
    "invited_or_removed": ["open organization/team", "open members", "open invites", "open removed/pending members if visible"],
    "wallet_exists": ["open wallet overview", "open deposit preview", "open transactions/activity"],
    "active": ["open account settings", "open privacy/security", "open connected apps"],
    "limited": ["open role-limited section", "open visible reports", "open permission page"],
}


def _env_on(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


class AccountStateBuilder:
    """Builds role/state preparation plans from TargetProfilePacks.

    This is the missing bridge between rich scenarios and real bug bounty work:
    it tells BrowserAgent/TaskRunner which safe states should be prepared or at
    least captured before expecting high-confidence business-logic bugs.
    """

    def __init__(self, input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports"):
        self.input_dir = Path(input_dir)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.operator = os.getenv("ALISX_OPERATOR_ID", "kraeved")

    def build(self) -> list[AccountStatePlan]:
        if not _env_on("ALISX_ACCOUNT_STATE_BUILDER", "true"):
            return []
        profiles = _load(self.reports_dir / "TARGET_PROFILE_PACKS.json", {}).get("profiles", [])
        if not profiles:
            try:
                from alisx.nexus.target_profile_packs import build_target_profile_packs
                profiles = [asdict(p) for p in build_target_profile_packs(self.input_dir, self.reports_dir)]
            except Exception:
                profiles = []
        captured_summary = self._captured_summary()
        plans: list[AccountStatePlan] = []
        for p in profiles[: int(os.getenv("ALISX_ACCOUNT_STATE_PROFILE_LIMIT", "5"))]:
            tasks: list[AccountStateTask] = []
            for idx, rs in enumerate(p.get("role_states", [])[: int(os.getenv("ALISX_ACCOUNT_STATE_TASK_LIMIT", "32"))]):
                role = rs.get("role") or "attacker"
                state = rs.get("state") or "active"
                steps = self._steps_for(state, p.get("rich_routes", []))
                contracts = list(rs.get("checks", [])) or list(p.get("proof_contracts", [])[:4])
                debt = self._state_debt(role, state, captured_summary)
                tasks.append(AccountStateTask(
                    task_id=f"state_{p.get('name')}_{idx:02d}_{role}_{state}".replace("/", "_"),
                    profile=p.get("name", "unknown"),
                    role=role,
                    desired_state=state,
                    purpose=f"prepare/capture {role} in {state} for {', '.join(contracts[:4])}",
                    priority=min(100, int(p.get("priority", 50)) + (10 if not debt else 0)),
                    safe_steps=steps,
                    proof_contracts=contracts,
                    needed_from_user=debt,
                    evidence={"operator": self.operator, "captured_summary": captured_summary},
                ))
            plans.append(AccountStatePlan(
                plan_id=f"account_state_{p.get('name')}_{abs(hash(json.dumps(p, sort_keys=True, default=str))) % 100000:05d}",
                target_profile=p.get("name", "unknown"),
                priority=max([t.priority for t in tasks] or [0]),
                tasks=sorted(tasks, key=lambda t: t.priority, reverse=True),
                coverage_debt=self._profile_debt(p, captured_summary),
                notes=["safe preparation only", "no financial/destructive submit", "used by TaskRunner and BrowserAgent as guidance"],
            ))
        plans.sort(key=lambda x: x.priority, reverse=True)
        self.write(plans)
        return plans

    def _captured_summary(self) -> dict[str, Any]:
        roles: set[str] = set()
        paths: list[str] = []
        methods: dict[str, int] = {}
        try:
            for e in load_dir(self.input_dir):
                roles.add(e.role.value)
                paths.append(e.url.lower())
                methods[e.method.upper()] = methods.get(e.method.upper(), 0) + 1
        except Exception:
            pass
        blob = " ".join(paths)
        return {
            "roles": sorted(roles),
            "methods": methods,
            "has_security": any(k in blob for k in ["security", "session", "mfa"]),
            "has_billing": any(k in blob for k in ["billing", "invoice", "subscription", "payment"]),
            "has_org": any(k in blob for k in ["team", "org", "organization", "member", "invite"]),
            "has_dev": any(k in blob for k in ["developer", "api", "oauth", "key", "app"]),
            "has_wallet": any(k in blob for k in ["wallet", "balance", "deposit", "transaction"]),
            "request_count": len(paths),
        }

    def _steps_for(self, state: str, routes: list[str]) -> list[dict[str, Any]]:
        text_steps = STATE_STEP_TEMPLATES.get(state, STATE_STEP_TEMPLATES.get("active", []))
        safe_routes = [r for r in routes if not any(x in r.lower() for x in ["withdraw", "delete", "transfer", "payment/confirm", "password/change"])]
        return [{"step": i + 1, "action": s, "candidate_routes": safe_routes[:8], "mode": "browser_safe_navigation"} for i, s in enumerate(text_steps)]

    def _state_debt(self, role: str, state: str, summary: dict[str, Any]) -> list[str]:
        debt = []
        if len(summary.get("roles", [])) < 2:
            debt.append("need both attacker and victim captured")
        mapping = {
            "key": "has_dev", "app": "has_dev", "billing": "has_billing", "paid": "has_billing", "trial": "has_billing",
            "invite": "has_org", "member": "has_org", "removed": "has_org", "wallet": "has_wallet", "session": "has_security",
        }
        st = f"{role} {state}".lower()
        for token, flag in mapping.items():
            if token in st and not summary.get(flag):
                debt.append(f"need capture for {token} flow")
        return debt[:8]

    def _profile_debt(self, profile: dict[str, Any], summary: dict[str, Any]) -> list[str]:
        debt = []
        if summary.get("request_count", 0) < 80:
            debt.append("capture is thin; rich platforms need more UI coverage")
        for g in profile.get("capture_goals", [])[:20]:
            if "prepare role/state" in g:
                debt.append(g)
        return debt[:30]

    def write(self, plans: list[AccountStatePlan]) -> None:
        data = {"plans": [asdict(p) for p in plans], "operator": self.operator}
        (self.reports_dir / "ACCOUNT_STATE_BUILDER.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# Account State Builder", "", "Safe role/state preparation plan for richer business-logic proofs.", ""]
        for p in plans:
            lines += [f"## {p.target_profile}", f"- priority: **{p.priority}**", f"- tasks: {len(p.tasks)}", "", "### Top tasks"]
            for t in p.tasks[:12]:
                lines += [f"- **{t.role} → {t.desired_state}**: {t.purpose}"]
                if t.needed_from_user:
                    lines += [f"  - needs: {', '.join(t.needed_from_user)}"]
            if p.coverage_debt:
                lines += ["", "### Coverage debt"] + [f"- {x}" for x in p.coverage_debt[:12]]
            lines.append("")
        (self.reports_dir / "ACCOUNT_STATE_BUILDER.md").write_text("\n".join(lines), encoding="utf-8")


def build_account_state_plan(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> list[AccountStatePlan]:
    return AccountStateBuilder(input_dir, reports_dir).build()


def run_account_state_builder(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> list[AccountStatePlan]:
    return build_account_state_plan(input_dir, reports_dir)
