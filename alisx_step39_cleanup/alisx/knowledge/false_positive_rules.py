from __future__ import annotations

"""Canonical false-positive knowledge for final decision filtering.

This module is the single owner for known-noise rules. DecisionEngine consumes it
before producing CONFIRMED so engines cannot promote noisy observations into
confirmed findings.
"""

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from alisx.core.decision_contract import FinalStatus
from alisx.knowledge.security_knowledge_graph import normalize_bug_type

DEFAULT_FALSE_POSITIVE_RULE_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "false_positive_rules.json"


@dataclass(frozen=True)
class FalsePositiveRule:
    rule_id: str
    title: str
    bug_types: tuple[str, ...]
    signals_any: tuple[str, ...]
    outcome: FinalStatus
    reason: str
    requires_absent: tuple[str, ...] = ()
    classification: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FalsePositiveRule":
        rule_id = str(raw.get("rule_id") or "").strip()
        if not rule_id:
            raise ValueError("false-positive rule missing rule_id")
        signals = tuple(str(x).strip() for x in raw.get("signals_any") or [] if str(x).strip())
        if not signals:
            raise ValueError(f"false-positive rule {rule_id} missing signals_any")
        outcome = FinalStatus(str(raw.get("outcome") or "INCONCLUSIVE").upper())
        if outcome == FinalStatus.CONFIRMED:
            raise ValueError(f"false-positive rule {rule_id} cannot return CONFIRMED")
        known = {"rule_id", "title", "bug_types", "signals_any", "requires_absent", "outcome", "classification", "reason"}
        return cls(
            rule_id=rule_id,
            title=str(raw.get("title") or rule_id),
            bug_types=tuple(normalize_bug_type(str(x)) for x in raw.get("bug_types") or ["*"] if str(x).strip()),
            signals_any=signals,
            requires_absent=tuple(str(x).strip() for x in raw.get("requires_absent") or [] if str(x).strip()),
            outcome=outcome,
            classification=str(raw.get("classification") or ""),
            reason=str(raw.get("reason") or rule_id),
            metadata={k: v for k, v in raw.items() if k not in known},
        )


@dataclass(frozen=True)
class FalsePositiveMatch:
    matched: bool
    rule_id: str = ""
    status: FinalStatus = FinalStatus.INCONCLUSIVE
    reason: str = ""
    classification: str = ""
    signals: tuple[str, ...] = ()

    @classmethod
    def none(cls) -> "FalsePositiveMatch":
        return cls(matched=False)

    def to_metadata(self) -> dict[str, Any]:
        if not self.matched:
            return {"matched": False}
        return {
            "matched": True,
            "rule_id": self.rule_id,
            "status": self.status.value,
            "reason": self.reason,
            "classification": self.classification,
            "signals": list(self.signals),
        }


class FalsePositiveRules:
    """Evaluates known noise before final reportable verdicts."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_FALSE_POSITIVE_RULE_PATH
        self.rules = self._load(self.path)

    @staticmethod
    def _load(path: Path) -> tuple[FalsePositiveRule, ...]:
        if not path.exists():
            raise FileNotFoundError(f"false-positive rules not found: {path}")
        with path.open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        raw_rules = payload.get("rules") if isinstance(payload, dict) else payload
        if not isinstance(raw_rules, list) or not raw_rules:
            raise ValueError("false-positive rules must contain non-empty rules list")
        rules = tuple(FalsePositiveRule.from_dict(dict(item)) for item in raw_rules if isinstance(item, dict))
        ids = [rule.rule_id for rule in rules]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate false-positive rule_id")
        return rules

    def evaluate(self, *, bug_type: str | None = None, observation: dict[str, Any] | None = None) -> FalsePositiveMatch:
        obs = _flatten_observation(observation or {})
        normalized_bug_type = normalize_bug_type(bug_type or _first_str(obs, "bug_type", "knowledge_bug_type", "category", "probe_type"))
        for rule in self.rules:
            if not _bug_type_matches(rule.bug_types, normalized_bug_type):
                continue
            matched = tuple(signal for signal in rule.signals_any if _truthy(obs.get(signal)))
            if not matched:
                continue
            if any(_truthy(obs.get(name)) for name in rule.requires_absent):
                continue
            return FalsePositiveMatch(
                matched=True,
                rule_id=rule.rule_id,
                status=rule.outcome,
                reason=rule.reason,
                classification=rule.classification,
                signals=matched,
            )
        return FalsePositiveMatch.none()

    def validate_complete(self) -> None:
        for rule in self.rules:
            if not rule.rule_id or not rule.signals_any or rule.outcome == FinalStatus.CONFIRMED:
                raise ValueError(f"invalid false-positive rule: {rule}")


def _bug_type_matches(rule_bug_types: Iterable[str], bug_type: str) -> bool:
    values = {normalize_bug_type(v) for v in rule_bug_types}
    return "*" in values or not bug_type or bug_type in values


def _flatten_observation(value: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, item in value.items():
        norm_key = str(key)
        out[norm_key] = item
        if isinstance(item, dict):
            nested = _flatten_observation(item, prefix=f"{prefix}{norm_key}.")
            out.update(nested)
        elif isinstance(item, list):
            for entry in item:
                if isinstance(entry, str):
                    out.setdefault(entry, True)
    return out


def _first_str(mapping: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on", "observed", "present"}
    return bool(value)


@lru_cache(maxsize=1)
def get_false_positive_rules() -> FalsePositiveRules:
    rules = FalsePositiveRules()
    rules.validate_complete()
    return rules
