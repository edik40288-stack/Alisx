from __future__ import annotations
from urllib.parse import urlparse
from alisx.core.config import SafetyConfig
from alisx.core.models import Mission

class SafetyPolicy:
    def __init__(self, cfg: SafetyConfig):
        self.cfg = cfg

    def in_scope(self, url: str) -> tuple[bool, str]:
        host = urlparse(url).hostname or ""
        if not self.cfg.target_domains:
            return False, "no target domains configured"
        if any(host == d or host.endswith("." + d) for d in self.cfg.target_domains):
            return True, "host is in allowlist"
        return False, f"host {host} not in allowlist"

    def can_run(self, mission: Mission) -> tuple[bool, str]:
        if not self.cfg.authorized_testing:
            return False, "authorized testing flag is false"
        ok, reason = self.in_scope(mission.endpoint)
        if not ok:
            return False, reason
        if mission.mutation:
            if not self.cfg.active_mode:
                return False, "mutation mission requires active mode"
            if not self.cfg.allow_mutations:
                return False, "mutations are disabled"
            if mission.category not in self.cfg.allow_mutation_categories:
                return False, f"mutation category {mission.category} is not allowed"
        return True, "allowed"
