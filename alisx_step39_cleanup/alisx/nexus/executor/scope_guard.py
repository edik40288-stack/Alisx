from __future__ import annotations

import os
from alisx.nexus.env_policy import env_target_url, lab_max_power_enabled, env_host_allowed_for_target, env_target_hosts
from urllib.parse import urlparse
from .execution_plan import CONDITIONAL_METHODS, SAFE_METHODS, ExecutionBatchPolicy, ExecutionPlan, GuardDecision

def _lab_max_power() -> bool:
    return lab_max_power_enabled()


DANGEROUS_PATH_TERMS = (
    "delete", "remove", "destroy", "withdraw", "payout", "transfer", "purchase", "buy", "sell",
    "trade", "order", "close", "disable", "revoke", "submit-kyc", "kyc/submit", "payment/confirm",
)


def _human_min_interval_seconds() -> float:
    """Human-paced execution interval shared by guarded executor.

    MAX_POWER may allow deeper boundary checks, but it must not remove pacing.
    Coverage stays broad; requests are still sent one-by-one with a human-like
    gap unless the operator explicitly overrides ALISX_GUARDED_EXECUTOR_INTERVAL.
    """
    if os.getenv("ALISX_GUARDED_EXECUTOR_INTERVAL") is not None:
        try:
            return max(0.0, float(os.getenv("ALISX_GUARDED_EXECUTOR_INTERVAL", "0.25")))
        except Exception:
            return 0.25
    human = os.getenv("ALISX_HUMAN_PACE", "true").strip().lower() in {"1", "true", "yes", "on"}
    if not human:
        return 0.0 if _lab_max_power() else 0.25
    # Unit tests must stay fast unless a test explicitly sets the delay.
    # Real CLI/full runs do not set PYTEST_CURRENT_TEST and keep human pacing.
    if os.getenv("PYTEST_CURRENT_TEST") and os.getenv("ALISX_HUMAN_MIN_DELAY_MS") is None and os.getenv("ALISX_MIN_DELAY_MS") is None:
        return 0.0
    raw_ms = os.getenv("ALISX_HUMAN_MIN_DELAY_MS", os.getenv("ALISX_MIN_DELAY_MS", "1800"))
    try:
        return max(0.0, float(raw_ms) / 1000.0)
    except Exception:
        return 1.8


def load_policy(reports_dir=None, *, default_hosts: list[str] | None = None) -> ExecutionBatchPolicy:
    lab = _lab_max_power()
    live = lab or os.getenv("ALISX_GUARDED_EXECUTOR_LIVE", "false").strip().lower() in {"1", "true", "yes", "on"}
    allow_state = lab or os.getenv("ALISX_GUARDED_EXECUTOR_ALLOW_STATE_CHANGE", "false").strip().lower() in {"1", "true", "yes", "on"}
    methods = os.getenv("ALISX_GUARDED_EXECUTOR_METHODS", "GET,HEAD,OPTIONS").split(",")
    if lab:
        methods = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
    target = env_target_url()
    target_host = (urlparse(target if "://" in target else "https://" + target).hostname or "").lower() if target else ""
    host_list = sorted(env_target_hosts()) if target_host else []
    return ExecutionBatchPolicy(
        allowed_hosts=sorted(set(host_list)),
        allowed_methods=sorted({m.strip().upper() for m in methods if m.strip()} or SAFE_METHODS),
        max_total=_env_int("ALISX_GUARDED_EXECUTOR_MAX_TOTAL", 100000 if lab else 25),
        max_per_host=_env_int("ALISX_GUARDED_EXECUTOR_MAX_PER_HOST", 100000 if lab else 8),
        max_per_method=_env_int("ALISX_GUARDED_EXECUTOR_MAX_PER_METHOD", 100000 if lab else 12),
        require_live_env=True,
        dry_run_default=not live,
        allow_state_changing=allow_state,
        require_replay_approval_for_live=False if lab else True,
        timeout_seconds=float(os.getenv("ALISX_GUARDED_EXECUTOR_TIMEOUT", "20" if lab else "10")),
        min_interval_seconds=_human_min_interval_seconds(),
    )


def evaluate_scope(plan: ExecutionPlan, policy: ExecutionBatchPolicy, counters: dict[str, int]) -> GuardDecision:
    lab = _lab_max_power()
    parsed_target = urlparse(plan.target_url)
    host = (parsed_target.hostname or plan.host).lower().strip("[]")
    method = plan.method.upper()
    path = (parsed_target.path or "").lower()
    checks = {
        "host": host,
        "method": method,
        "host_allowed": not policy.allowed_hosts or host in policy.allowed_hosts,
        "method_allowed": method in set(policy.allowed_methods),
        "candidate_policy_method_allowed": not plan.execution_policy.get("allowed_methods") or method in {str(m).upper() for m in plan.execution_policy.get("allowed_methods", [])},
        "candidate_policy_mode": plan.execution_policy.get("mode") or plan.safety_profile,
        "safe_replay_count": plan.safe_replay_count,
        "budget_total_ok": counters.get("total", 0) < policy.max_total,
        "budget_host_ok": counters.get(f"host:{host}", 0) < policy.max_per_host,
        "budget_method_ok": counters.get(f"method:{method}", 0) < policy.max_per_method,
        "destructive_path": any(term in path for term in DANGEROUS_PATH_TERMS),
        "state_changing_method": method in CONDITIONAL_METHODS,
        "replay_approval_required": plan.requires_replay_approval,
        "declared_destructive_risk": plan.destructive_risk,
    }
    if lab:
        target_host = (urlparse(env_target_url()).hostname or "").lower() if env_target_url() else ""
        checks["env_target_host"] = target_host
        if not target_host:
            return GuardDecision(False, True, "env_target_url_required", checks)
        if not env_host_allowed_for_target(host):
            normalized_host = (urlparse(env_target_url()).hostname or "").lower() if env_target_url() else ""
            checks["normalized_target_host"] = normalized_host
            checks["host_normalization_attempted"] = bool(normalized_host)
            if normalized_host and not host:
                checks["host"] = normalized_host
            else:
                return GuardDecision(False, True, "not_env_target", checks)
        checks["host_allowed"] = True
        checks["lab_max_power_override"] = True
        checks["method_allowed"] = True
        checks["candidate_policy_method_allowed"] = True
        checks["budget_total_ok"] = True
        checks["budget_host_ok"] = True
        checks["budget_method_ok"] = True
        checks["destructive_path_marked_not_blocked"] = bool(checks["destructive_path"])
        checks["state_changing_allowed_by_lab"] = bool(checks["state_changing_method"])
        checks["replay_approval_bypassed_by_lab"] = bool(plan.requires_replay_approval)
        return GuardDecision(True, False, "allowed_live_lab_max_power", checks)
    if not checks["method_allowed"]:
        return GuardDecision(False, True, "method_not_allowed", checks)
    if not checks["candidate_policy_method_allowed"]:
        return GuardDecision(False, True, "candidate_execution_policy_method_mismatch", checks)
    if not checks["budget_total_ok"] or not checks["budget_host_ok"] or not checks["budget_method_ok"]:
        return GuardDecision(False, True, "budget_exceeded", checks)
    if checks["destructive_path"]:
        return GuardDecision(False, True, "destructive_path_blocked", checks)
    if checks["state_changing_method"] and not policy.allow_state_changing:
        return GuardDecision(False, True, "state_changing_method_requires_explicit_policy", checks)
    if policy.require_replay_approval_for_live and plan.requires_replay_approval and not policy.dry_run_default:
        return GuardDecision(False, True, "replay_approval_required_before_live_execution", checks)
    return GuardDecision(True, policy.dry_run_default, "allowed_dry_run" if policy.dry_run_default else "allowed_live", checks)


def mark_attempt(plan: ExecutionPlan, counters: dict[str, int]) -> None:
    host = plan.host
    method = plan.method.upper()
    counters["total"] = counters.get("total", 0) + 1
    counters[f"host:{host}"] = counters.get(f"host:{host}", 0) + 1
    counters[f"method:{method}"] = counters.get(f"method:{method}", 0) + 1


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.getenv(name, str(default))))
    except Exception:
        return default
