from __future__ import annotations

"""Legacy proof/reasoning migration guard.

Old nexus/proof modules may still be useful as evidence adapters, but they are
not final verdict authorities.  This module provides one explicit downgrade map
so old labels cannot silently re-enter reports as trustworthy decisions.
"""

from dataclasses import dataclass, asdict
from typing import Any

CANONICAL_DECISION_ENGINE = "alisx.decisions.decision_engine.DecisionEngine"
LEGACY_PROOF_PREFIXES = (
    "alisx.nexus.",
    "alisx.nexus.proof_v3.",
)

LEGACY_PROOF_STATUS_MAP: dict[str, str] = {
    "CONFIRMED": "LEGACY_ACCESS_SIGNAL",
    "TRUE_CONFIRMED": "LEGACY_ACCESS_SIGNAL",
    "CONFIRMED_ACCESS_PROOF": "LEGACY_ACCESS_SIGNAL",
    "IMPACT_CONFIRMED": "LEGACY_IMPACT_SIGNAL",
    "OWNERSHIP_IMPACT_CONFIRMED": "LEGACY_OWNERSHIP_IMPACT_SIGNAL",
    "SAFE_BOUNDARY_CONFIRMED": "LEGACY_BOUNDARY_SIGNAL",
    "SAFE_BOUNDARY_READY": "LEGACY_BOUNDARY_SIGNAL",
    "BOUNDARY_READY": "LEGACY_BOUNDARY_SIGNAL",
    "DETERMINISTIC_PROOF_READY": "LEGACY_PROOF_READY_SIGNAL",
    "PROOF_READY": "LEGACY_PROOF_READY_SIGNAL",
    "ACCESS_PROOF_STRONG": "LEGACY_ACCESS_SIGNAL",
    "OWNERSHIP_ACCESS_STRONG": "LEGACY_OWNERSHIP_SIGNAL",
}

FINAL_DECISION_STATUSES = {
    "CONFIRMED",
    "REFUTED",
    "INCONCLUSIVE",
    "BLOCKED_BY_SCOPE",
    "BLOCKED_BY_SAFETY",
    "ERROR",
}

@dataclass(frozen=True)
class LegacyMigrationResult:
    original_status: str
    migrated_status: str
    final_decision_allowed: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def migrate_legacy_proof_status(status: str | None) -> LegacyMigrationResult:
    original = str(status or "UNKNOWN").strip().upper()
    migrated = LEGACY_PROOF_STATUS_MAP.get(original, original)
    final_allowed = migrated in FINAL_DECISION_STATUSES and migrated != "CONFIRMED"
    if original == "CONFIRMED" or original.endswith("CONFIRMED") or "PROOF" in original or "BOUNDARY" in original:
        final_allowed = False
    return LegacyMigrationResult(
        original_status=original,
        migrated_status=migrated,
        final_decision_allowed=final_allowed,
        reason=(
            "legacy proof/reasoning status was downgraded to evidence signal; "
            f"final CONFIRMED can only come from {CANONICAL_DECISION_ENGINE}"
        ),
    )


def legacy_item_to_evidence_signal(item: dict[str, Any], *, source: str) -> dict[str, Any]:
    migrated = migrate_legacy_proof_status(item.get("verdict") or item.get("status") or item.get("final_status"))
    out = dict(item)
    out["legacy_source"] = source
    out["legacy_verdict"] = migrated.original_status
    out["verdict"] = migrated.migrated_status
    out["final_decision_allowed"] = migrated.final_decision_allowed
    out["migration_reason"] = migrated.reason
    return out


def assert_not_final_authority(module_name: str) -> None:
    if module_name.startswith(LEGACY_PROOF_PREFIXES):
        return
    raise AssertionError(f"{module_name} is not registered as a legacy proof adapter")
