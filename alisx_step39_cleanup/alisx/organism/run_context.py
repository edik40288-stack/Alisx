from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.core.evidence_store import EvidenceStore
from alisx.core.scope import ScopePolicy
from alisx.core.runtime_matrix import evidence_values
from alisx.core.env_policy import env_target_hosts, env_target_url

TRUTHY = {"1", "true", "yes", "on"}


@dataclass
class RunContext:
    mode: str = "full"
    input_dir: Path = Path("data/input")
    reports_dir: Path = Path("data/reports")
    evidence_dir: Path = Path("data/evidence")
    decisions_path: Path = Path("data/reports/DECISIONS.json")
    seed_data_dir: Path = Path("seed_data")
    target_url: str | None = None
    run_id: str = field(default_factory=lambda: f"run_{int(time.time() * 1000)}")
    artifacts: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    scope_policy: ScopePolicy | None = None
    evidence_store: EvidenceStore | None = None

    @classmethod
    def build(
        cls,
        *,
        mode: str = "full",
        input_dir: str | Path = "data/input",
        reports_dir: str | Path = "data/reports",
        evidence_dir: str | Path = "data/evidence",
        decisions_path: str | Path | None = None,
        seed_data_dir: str | Path = "seed_data",
        target_url: str | None = None,
    ) -> "RunContext":
        reports = Path(reports_dir)
        evidence = Path(evidence_dir)
        decisions = Path(decisions_path) if decisions_path else reports / "DECISIONS.json"
        # Live target has exactly one source of truth: environment/.env.
        # CLI/profile target_url values are intentionally ignored to prevent stale
        # seeds or historical profiles from silently steering a run elsewhere.
        env_url = env_target_url()
        target_url = env_url or None
        ctx = cls(
            mode=mode,
            input_dir=Path(input_dir),
            reports_dir=reports,
            evidence_dir=evidence,
            decisions_path=decisions,
            seed_data_dir=Path(seed_data_dir),
            target_url=target_url,
        )
        ctx.scope_policy = ScopePolicy.from_env()
        target_host = (urlparse(str(target_url or "")).hostname or "").lower().strip("[]")
        if target_host:
            base = ".".join(target_host.split(".")[-2:]) if "." in target_host else target_host
            # Env target owns scope for this run. Include explicit/observed moved
            # target hosts so redirects from ALISX_TARGET_URL stay in-scope.
            ctx.scope_policy.allowed_domains = sorted({target_host, base, *env_target_hosts()})
        elif not ctx.scope_policy.allowed_domains:
            ctx.scope_policy.allowed_domains = []
        ctx.scope_policy.require_explicit_domain_scope = True
        ctx.evidence_store = EvidenceStore(
            evidence,
            full_authorized_mode=evidence_values().full_local_evidence,
        )
        return ctx

    def ensure_dirs(self) -> None:
        self.input_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.decisions_path.parent.mkdir(parents=True, exist_ok=True)
