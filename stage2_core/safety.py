from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from .config import Stage2Config
from .models import Endpoint, Mutation


@dataclass
class SafetyDecision:
    allowed: bool
    reason: str


class ExecutionPolicy:
    """Single .env-driven policy gate for Stage 2 execution.

    This module does not hardcode forbidden methods/actions. It classifies the request
    using config-provided method/path/risk sets, then applies config booleans.
    """

    def __init__(self, config: Stage2Config):
        self.config = config
        self._confirmed_destructive: set[str] = set()

    def is_state_changing_method(self, method: str) -> bool:
        return method.upper() in set(self.config.state_changing_methods)

    def is_destructive_method(self, method: str) -> bool:
        return method.upper() in set(self.config.destructive_methods)

    def _host_allowed(self, url: str) -> bool:
        host = (urlparse(url).hostname or "").lower().strip(".")
        for raw in self.config.allowed_hosts:
            allowed = raw.lower().strip()
            if allowed.startswith("*.") and host.endswith(allowed[1:]):
                return True
            if host == allowed or host.endswith("." + allowed):
                return True
        return False

    def _path_keyword_allowed(self, url: str) -> SafetyDecision:
        if not self.config.enable_path_keyword_blocklist:
            return SafetyDecision(True, "path_keyword_blocklist_disabled_by_env")
        path = (urlparse(url).path or "").lower()
        for kw in self.config.blocked_path_keywords:
            if kw and kw in path:
                return SafetyDecision(False, f"blocked_path_keyword_by_env:{kw}")
        return SafetyDecision(True, "allowed")

    def _profile_allowed(self, method: str, url: str) -> SafetyDecision:
        if not self.config.enable_execution_profile_gates:
            return SafetyDecision(True, "execution_profile_gates_disabled_by_env")
        profile = self.config.execution_profile
        path = (urlparse(url).path or "").lower()
        if profile == "readonly" and method.upper() not in set(self.config.readonly_allowed_methods):
            return SafetyDecision(False, "execution_profile_readonly_blocked_by_env")
        if profile == "safe" and self.config.safe_block_destructive_paths:
            if self.is_state_changing_method(method) and any(term and term in path for term in self.config.destructive_path_terms):
                return SafetyDecision(False, "execution_profile_safe_path_blocked_by_env")
        return SafetyDecision(True, "allowed")

    def _destructive_confirmation_allowed(self, method: str, url: str) -> SafetyDecision:
        if not self.is_destructive_method(method):
            return SafetyDecision(True, "not_destructive_method_by_env")
        if not self.config.allow_destructive:
            return SafetyDecision(False, "destructive_method_disabled_by_env")
        if not self.config.require_destructive_confirmation:
            return SafetyDecision(True, "destructive_confirmation_disabled_by_env")
        key = method.upper() + " " + urlparse(url).path
        if key in self._confirmed_destructive:
            return SafetyDecision(True, "destructive_confirmed_in_this_run")
        try:
            answer = input(f"WARNING destructive endpoint {key}. Type '{self.config.destructive_confirmation_phrase}' to continue: ")
        except EOFError:
            answer = ""
        if answer.strip() != self.config.destructive_confirmation_phrase:
            return SafetyDecision(False, "destructive_confirmation_failed_by_env_phrase")
        self._confirmed_destructive.add(key)
        return SafetyDecision(True, "destructive_confirmed_by_operator")

    def endpoint_allowed_for_baseline(self, endpoint: Endpoint, url: str) -> SafetyDecision:
        method = endpoint.method.upper()
        if not self.config.enable_network or self.config.mode == "plan_only":
            return SafetyDecision(False, "network_or_run_disabled_by_env")
        if not self._host_allowed(url):
            return SafetyDecision(False, "host_not_allowed_by_env")
        if endpoint.validation_status == "unconfirmed" and not self.config.execute_unconfirmed:
            return SafetyDecision(False, "unconfirmed_endpoint_disabled_by_env")
        if method not in set(self.config.allowed_methods):
            return SafetyDecision(False, "method_not_allowed_by_env")
        profile = self._profile_allowed(method, url)
        if not profile.allowed:
            return profile
        destructive = self._destructive_confirmation_allowed(method, url)
        if not destructive.allowed:
            return destructive
        if self.is_state_changing_method(method) and not self.config.enable_state_changing_baseline:
            return SafetyDecision(False, "state_changing_baseline_disabled_by_env")
        if self.is_destructive_method(method) and not self.config.enable_destructive_baseline:
            return SafetyDecision(False, "destructive_baseline_disabled_by_env")
        path_decision = self._path_keyword_allowed(url)
        if not path_decision.allowed:
            return path_decision
        return SafetyDecision(True, "allowed")

    def mutation_allowed(self, mutation: Mutation, endpoint: Endpoint, url: str) -> SafetyDecision:
        method = endpoint.method.upper()
        base = self.endpoint_allowed_for_baseline(endpoint, url)
        if not base.allowed:
            return base
        if not mutation.executable:
            return SafetyDecision(False, f"mutation_family_execute_disabled_by_env:{mutation.env_flag or mutation.mutation_type}")
        if self.is_state_changing_method(method) and not self.config.enable_state_changing_mutations:
            return SafetyDecision(False, "state_changing_mutations_disabled_by_env")
        if self.is_destructive_method(method) and not self.config.enable_destructive_mutations:
            return SafetyDecision(False, "destructive_mutations_disabled_by_env")
        if mutation.risk == "high" and not self.config.enable_high_risk_mutations:
            return SafetyDecision(False, "high_risk_mutations_disabled_by_env")
        return SafetyDecision(True, "allowed")


SafetyPolicy = ExecutionPolicy
