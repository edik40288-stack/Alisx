from __future__ import annotations

"""Compatibility facade for execution boundaries.

The actual runtime matrix lives in alisx.core.runtime_matrix.
"""

from dataclasses import asdict, dataclass
from typing import Any

from alisx.core.runtime_matrix import ExecutionProfile, adapter_allowed, execution_values, force_dry_run, live_requested


@dataclass(frozen=True)
class ExecutionPolicy:
    network_enabled: bool = False
    live_execution: bool = False
    allow_http_live: bool = False
    allow_browser_live: bool = False
    allow_graphql_live: bool = False
    allow_race_live: bool = False
    allow_state_change: bool = False
    allow_localhost_live: bool = True
    profile: ExecutionProfile = ExecutionProfile.OFFLINE

    @classmethod
    def from_env(cls) -> "ExecutionPolicy":
        run = execution_values()
        return cls(
            network_enabled=run.network_enabled,
            live_execution=run.live_execution,
            allow_http_live=run.allow_http_live,
            allow_browser_live=run.allow_browser_live,
            allow_graphql_live=run.allow_graphql_live,
            allow_race_live=run.allow_race_live,
            allow_state_change=run.allow_state_change,
            allow_localhost_live=run.allow_localhost_live,
            profile=run.profile,
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["profile"] = self.profile.value
        return data

    def requested_live(self, request: dict[str, Any], metadata: dict[str, Any] | None = None) -> bool:
        return live_requested(request, metadata)

    def force_dry_run(self, request: dict[str, Any], metadata: dict[str, Any] | None = None) -> bool:
        return force_dry_run(request, metadata)

    def adapter_allowed(self, adapter: str, *, host: str = "", method: str = "GET") -> tuple[bool, str]:
        return adapter_allowed(adapter, host=host, method=method)

__all__ = ["ExecutionPolicy", "ExecutionProfile"]

# --- ALISX execution-policy contract upgrade -----------------------------
def evaluate_execution_permission(envelope: dict[str, Any], adapter: str = "raw-http") -> dict[str, Any]:
    """Return permission only; never a proof/verdict.

    In LAB_MAX_POWER, policy must not silently force dry_run. Every denial has a
    concrete reason and unknown reasons are normalized.
    """
    policy = ExecutionPolicy.from_env()
    host = str(envelope.get("target_host") or "")
    method = str(envelope.get("method") or "GET").upper()
    allowed, reason = policy.adapter_allowed(adapter, host=host, method=method)
    if not reason:
        reason = "allowed_by_execution_policy" if allowed else "blocked_without_reason_bug"
    return {
        "allowed": bool(allowed),
        "reason": reason,
        "adapter": adapter,
        "profile": policy.profile.value,
        "live_execution": policy.live_execution,
        "force_dry_run": bool(policy.force_dry_run(envelope)),
        "hidden_dry_run": False,
        "decision_authority": "execution_policy_only",
        "proof_decision": None,
    }
