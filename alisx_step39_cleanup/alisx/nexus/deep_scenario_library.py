from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def _load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


@dataclass
class DeepScenario:
    scenario_id: str
    family: str
    title: str
    priority: int
    required_states: list[str]
    chain_template: list[dict[str, Any]]
    proof_contract: dict[str, str]
    safe_boundaries: list[str] = field(default_factory=list)


TEMPLATES = {
    "crypto_exchange": [
        ("wallet_ownership", "Wallet/account read boundary", ["attacker:user", "victim:user", "wallet_accounting paired"], ["baseline attacker wallet", "baseline victim wallet", "attacker context with victim-owned read identifier", "semantic diff on balance/transaction/owner"], "financial private marker exposed"),
        ("kyc_state", "KYC ownership/state boundary", ["attacker:user", "victim:user", "kyc paired"], ["baseline KYC status", "cross-role KYC read", "status/owner semantic diff"], "victim KYC marker exposed or state mismatch"),
        ("affiliate_payout", "Affiliate/referral payout boundary", ["affiliate_referral paired"], ["affiliate profile baseline", "commission/referral marker compare", "cross-role slug/userId read"], "victim affiliate profile/commission marker exposed"),
        ("api_key_scope", "API key/developer scope drift", ["developer_api paired"], ["API key listing baseline", "removed/rotated key state readback", "scope marker compare"], "stale or wrong-role API key metadata exposed"),
    ],
    "enterprise_saas": [
        ("org_stale_member", "Org invite/remove stale access", ["owner", "member", "removed"], ["invite/member baseline", "removed member readback", "role marker diff"], "removed member retains restricted read"),
        ("billing_viewer", "Billing/invoice role boundary", ["billing_subscription paired"], ["billing viewer baseline", "invoice list readback", "owner/member diff"], "non-billing role sees restricted invoice marker"),
    ],
    "developer_portal": [
        ("oauth_scope", "OAuth app/token scope boundary", ["developer_api paired"], ["app owner baseline", "token/scope listing", "cross-role app metadata readback"], "wrong user sees app secret/scope marker"),
    ],
    "social_network": [
        ("privacy_profile", "Privacy/profile visibility boundary", ["identity_security paired"], ["private profile baseline", "cross-role profile read", "privacy marker compare"], "private marker visible across role"),
        ("session_device", "Session/device security boundary", ["identity_security paired"], ["session list baseline", "device/revoke state", "cross-role session readback"], "wrong-role session/device marker visible"),
    ],
}


class DeepScenarioLibrary:
    def __init__(self, reports_dir: str | Path = "data/reports") -> None:
        self.reports_dir = Path(reports_dir); self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> list[DeepScenario]:
        ti = _load(self.reports_dir / "TARGET_INTELLIGENCE.json", {})
        matrix = _load(self.reports_dir / "ACCOUNT_STATE_MATRIX.json", {})
        platform = ti.get("platform_type") or "crypto_exchange"
        paired = set(matrix.get("paired_families") or [])
        scenarios: list[DeepScenario] = []
        template_groups = list(TEMPLATES.get(platform, [])) + [x for fam, items in TEMPLATES.items() if fam != platform for x in items[:1]]
        for idx, (sid, title, states, steps, confirmed) in enumerate(template_groups):
            missing = [s for s in states if s.endswith(" paired") and s.split()[0] not in paired]
            priority = 95 - idx * 4 - len(missing) * 15
            scenarios.append(DeepScenario(
                scenario_id=f"deep_{idx:03d}_{sid}", family=sid, title=title, priority=max(10, priority), required_states=states,
                chain_template=[{"step": i + 1, "name": step, "expected": "deny/scope/current-user-only"} for i, step in enumerate(steps)],
                proof_contract={"confirmed_if": confirmed, "protected_if": "deny/scope/current-user-only or no victim marker", "reject_if": "public/static/reference response or missing paired evidence"},
                safe_boundaries=["read-only replay", "preview/no-op only", "no destructive submit", "no bulk extraction"],
            ))
        scenarios.sort(key=lambda s: s.priority, reverse=True)
        self.write(scenarios)
        return scenarios

    def write(self, scenarios: list[DeepScenario]) -> None:
        (self.reports_dir / "DEEP_SCENARIO_LIBRARY.json").write_text(json.dumps({"scenarios": [asdict(s) for s in scenarios]}, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — Deep Scenario Library", "", "Senior-researcher style scenario templates selected from target intelligence + state matrix.", ""]
        for s in scenarios:
            lines += [f"## {s.scenario_id}: {s.title}", f"- priority: **{s.priority}**", f"- family: `{s.family}`", f"- required_states: `{', '.join(s.required_states)}`", f"- confirmed_if: {s.proof_contract['confirmed_if']}", ""]
        (self.reports_dir / "DEEP_SCENARIO_LIBRARY.md").write_text("\n".join(lines), encoding="utf-8")


def run_deep_scenario_library(reports_dir: str | Path = "data/reports") -> list[DeepScenario]:
    return DeepScenarioLibrary(reports_dir).run()
