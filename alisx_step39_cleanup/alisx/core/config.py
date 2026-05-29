from __future__ import annotations
from dataclasses import dataclass, field
import os
from alisx.core.runtime_matrix import target_url as _matrix_target_url, target_domains as _matrix_target_domains, active_values, execution_values

@dataclass
class SafetyConfig:
    target_domains: list[str] = field(default_factory=list)
    target_url: str = ""
    authorized_testing: bool = False
    active_mode: bool = False
    allow_mutations: bool = False
    allow_mutation_categories: list[str] = field(default_factory=list)
    max_mutations_per_endpoint: int = 10
    rate_limit_ms: int = 250
    attacker_name: str = "attacker"
    victim_name: str = "victim"

    @classmethod
    def from_env(cls) -> "SafetyConfig":
        def boolv(name: str, default: str = "false") -> bool:
            candidates = [name]
            if name.startswith("ALISX_"):
                candidates.append(name[6:])
            elif name.startswith("ALIS_"):
                candidates.append(name[5:])
            else:
                candidates += ["ALISX_" + name, "ALIS_" + name]
            for key in candidates:
                if key in os.environ:
                    return os.getenv(key, default).strip().lower() in {"1", "true", "yes", "on"}
            return str(default).strip().lower() in {"1", "true", "yes", "on"}
        def csv(name: str) -> list[str]:
            return [x.strip() for x in os.getenv(name, "").split(",") if x.strip()]
        return cls(
            target_domains=_matrix_target_domains(),
            target_url=_matrix_target_url(),
            authorized_testing=active_values().explicit_authorized_mode,
            active_mode=active_values().authorized_active_mode,
            allow_mutations=execution_values().allow_state_change,
            allow_mutation_categories=csv("ALISX_ALLOW_MUTATION_CATEGORIES") or csv("ALIS_REPLAY_ALLOW_MUTATING_CATEGORIES"),
            max_mutations_per_endpoint=int(os.getenv("ALISX_MAX_MUTATIONS_PER_ENDPOINT", os.getenv("ALIS_REPLAY_MAX_MUTATIONS", "10"))),
            rate_limit_ms=int(os.getenv("ALISX_RATE_LIMIT_MS", os.getenv("ALIS_REPLAY_RATE_LIMIT_MS", "250"))),
            attacker_name=os.getenv("ALISX_ATTACKER_NAME", os.getenv("ALIS_ATTACKER_NAME", "attacker")),
            victim_name=os.getenv("ALISX_VICTIM_NAME", os.getenv("ALIS_VICTIM_NAME", "victim")),
        )
