from __future__ import annotations

import json
import os
from alisx.core.runtime_matrix import matrix
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def enabled(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class InfraStatus:
    component: str
    enabled: bool
    mode: str
    status: str
    details: dict[str, Any] = field(default_factory=dict)


class BrowserInfraOrchestrator:
    """Full Browser Orchestration + OOB registry.

    This layer centralizes operator identity, CDP readiness, human-like timings,
    OOB callback registration metadata, and safe browser-action strategy. It does
    not run blind SSRF or anti-fraud bypass automatically; it gives the rest of the
    framework a serious, auditable infra contract.
    """

    def __init__(self, reports_dir: str | Path = "data/reports", attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.attacker_cdp = attacker_cdp or os.getenv("ALISX_ATTACKER_CDP", "http://127.0.0.1:9222")
        self.victim_cdp = victim_cdp or os.getenv("ALISX_VICTIM_CDP", "http://127.0.0.1:9333")
        self.operator = os.getenv("ALISX_OPERATOR_ID", "kraeved")

    def run(self) -> list[InfraStatus]:
        statuses = [
            self.operator_identity(),
            self.browser_orchestration(),
            self.cdp_readiness("attacker", self.attacker_cdp),
            self.cdp_readiness("victim", self.victim_cdp),
            self.oob_registry(),
            self.human_like_timings(),
            self.safety_contract(),
        ]
        self.write(statuses)
        return statuses

    def operator_identity(self) -> InfraStatus:
        return InfraStatus("operator_identity", True, "active_headers", "enabled", {"operator": self.operator, "headers": {"X-ALIS-Operator": self.operator, "X-Requested-By": self.operator}})

    def browser_orchestration(self) -> InfraStatus:
        return InfraStatus("browser_orchestration", enabled("ALISX_CYCLE_INFRA_BROWSER", "true"), "cdp/playwright", "delegated_to_browser_agent_ui_automation", {"agent_level": os.getenv("ALISX_BROWSER_AGENT_LEVEL", "5"), "ui_level": os.getenv("ALISX_UI_AUTOMATION_LEVEL", "5"), "allow_submit": os.getenv("ALISX_UI_AUTO_ALLOW_SUBMIT", "false")})

    def cdp_readiness(self, role: str, cdp: str) -> InfraStatus:
        # We avoid network probing here to keep command fast/offline-safe. CDPFetcher
        # performs real connection checks at execution time.
        ready = bool(cdp and cdp.startswith("http"))
        return InfraStatus(f"cdp_{role}", ready, "remote_debugging", "configured" if ready else "missing", {"cdp": cdp})

    def oob_registry(self) -> InfraStatus:
        cb = os.getenv("ALISX_OOB_CALLBACK_URL", "").strip()
        enabled_oob = enabled("ALISX_CYCLE_INFRA_OOB", "false")
        corr = f"kraeved-{int(time.time())}"
        data = {"callback_url": cb, "correlation_prefix": corr, "usage": "payload_generators guided_oob candidates only unless authorised gate is added"}
        return InfraStatus("oob_callback", enabled_oob, "guided_oob", "configured" if cb else "missing_callback_url", data)

    def human_like_timings(self) -> InfraStatus:
        return InfraStatus("human_like_rate_limits", True, "rate_limit_contract", "enabled", {"rate_limit_ms": os.getenv("ALISX_RATE_LIMIT_MS", "150"), "ui_delay_ms": os.getenv("ALISX_UI_AUTO_DELAY_MS", "250"), "jitter_ms": os.getenv("ALISX_UI_AUTO_JITTER_MS", "120")})

    def safety_contract(self) -> InfraStatus:
        return InfraStatus("execution_gates", True, "runtime_matrix", "active", {"profile": matrix().run.profile.value, "network_enabled": matrix().run.network_enabled, "state_change": matrix().run.allow_state_change, "race": matrix().run.allow_race_live})

    def write(self, statuses: list[InfraStatus]) -> None:
        data = [asdict(x) for x in statuses]
        (self.reports_dir / "BROWSER_INFRA_ORCHESTRATION.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# Browser Orchestration + OOB 8.5", ""]
        for s in statuses:
            lines.append(f"- **{s.component}** enabled=`{s.enabled}` mode=`{s.mode}` status=`{s.status}` details=`{s.details}`")
        (self.reports_dir / "BROWSER_INFRA_ORCHESTRATION.md").write_text("\n".join(lines), encoding="utf-8")


def run_browser_infra(reports_dir: str | Path = "data/reports", attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[InfraStatus]:
    return BrowserInfraOrchestrator(reports_dir, attacker_cdp, victim_cdp).run()
