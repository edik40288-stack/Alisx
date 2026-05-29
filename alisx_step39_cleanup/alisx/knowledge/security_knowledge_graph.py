from __future__ import annotations

"""Canonical Security Knowledge Graph for bug-class planning.

This module is the single project owner for vulnerability-pattern knowledge used
by engines when they generate probe plans.  It is intentionally data-backed
(`data/knowledge/bug_patterns.json`) so taxonomy changes do not create duplicate
hard-coded mini taxonomies across engines.
"""

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

DEFAULT_PATTERN_PATH = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "bug_patterns.json"
DEFAULT_CLASS_DIR = Path(__file__).resolve().parents[2] / "data" / "knowledge" / "classes"

REQUIRED_RULE_FIELDS = (
    "signals",
    "probe_strategy",
    "verification_strategy",
    "refutation_strategy",
    "false_positive_rules",
    "false_positive_signals",
    "confirmed_requires",
    "evidence_requirements",
    "blocked_actions",
)


@dataclass(frozen=True)
class BugPattern:
    bug_type: str
    signals: tuple[str, ...]
    probe_strategy: tuple[str, ...]
    verification_strategy: tuple[str, ...]
    refutation_strategy: tuple[str, ...]
    false_positive_rules: tuple[str, ...]
    false_positive_signals: tuple[str, ...]
    confirmed_requires: tuple[str, ...]
    evidence_requirements: tuple[str, ...]
    blocked_actions: tuple[str, ...]
    aliases: tuple[str, ...] = ()
    safe_methods: tuple[str, ...] = ()
    default_safety_classification: str = "SAFE_METADATA"
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "BugPattern":
        bug_type = str(raw.get("bug_type") or "").strip().upper()
        if not bug_type:
            raise ValueError("bug pattern missing bug_type")
        missing = [name for name in REQUIRED_RULE_FIELDS if not _non_empty_str_list(raw.get(name))]
        if missing:
            raise ValueError(f"bug pattern {bug_type} missing required rule fields: {', '.join(missing)}")
        known = {
            "bug_type", "aliases", "signals", "probe_strategy", "verification_strategy", "refutation_strategy",
            "false_positive_rules", "false_positive_signals", "confirmed_requires", "evidence_requirements",
            "blocked_actions", "safe_methods", "default_safety_classification",
        }
        metadata = {k: v for k, v in raw.items() if k not in known}
        return cls(
            bug_type=bug_type,
            aliases=tuple(str(x) for x in raw.get("aliases") or [] if str(x).strip()),
            signals=tuple(str(x) for x in raw["signals"]),
            probe_strategy=tuple(str(x) for x in raw["probe_strategy"]),
            verification_strategy=tuple(str(x) for x in raw["verification_strategy"]),
            refutation_strategy=tuple(str(x) for x in raw["refutation_strategy"]),
            false_positive_rules=tuple(str(x) for x in raw["false_positive_rules"]),
            false_positive_signals=tuple(str(x) for x in raw["false_positive_signals"]),
            confirmed_requires=tuple(str(x) for x in raw["confirmed_requires"]),
            evidence_requirements=tuple(str(x) for x in raw["evidence_requirements"]),
            blocked_actions=tuple(str(x) for x in raw["blocked_actions"]),
            safe_methods=tuple(str(x).upper() for x in raw.get("safe_methods") or [] if str(x).strip()),
            default_safety_classification=str(raw.get("default_safety_classification") or "SAFE_METADATA"),
            metadata=metadata,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "bug_type": self.bug_type,
            "aliases": list(self.aliases),
            "signals": list(self.signals),
            "probe_strategy": list(self.probe_strategy),
            "verification_strategy": list(self.verification_strategy),
            "refutation_strategy": list(self.refutation_strategy),
            "false_positive_rules": list(self.false_positive_rules),
            "false_positive_signals": list(self.false_positive_signals),
            "confirmed_requires": list(self.confirmed_requires),
            "evidence_requirements": list(self.evidence_requirements),
            "blocked_actions": list(self.blocked_actions),
            "safe_methods": list(self.safe_methods),
            "default_safety_classification": self.default_safety_classification,
            **self.metadata,
        }

    def planning_context(self) -> dict[str, Any]:
        return {
            "knowledge_bug_type": self.bug_type,
            "signals": list(self.signals),
            "probe_strategy": list(self.probe_strategy),
            "verification_strategy": list(self.verification_strategy),
            "refutation_strategy": list(self.refutation_strategy),
            "false_positive_rules": list(self.false_positive_rules),
            "false_positive_signals": list(self.false_positive_signals),
            "confirmed_requires": list(self.confirmed_requires),
            "evidence_requirements": list(self.evidence_requirements),
            "blocked_actions": list(self.blocked_actions),
            "default_safety_classification": self.default_safety_classification,
        }


class SecurityKnowledgeGraph:
    """Validated bug-pattern graph used by engines for probe-plan generation."""

    def __init__(self, pattern_path: str | Path | None = None) -> None:
        self.pattern_path = Path(pattern_path) if pattern_path else DEFAULT_PATTERN_PATH
        self.class_dir = DEFAULT_CLASS_DIR if self.pattern_path == DEFAULT_PATTERN_PATH else self.pattern_path.parent / "classes"
        self._patterns = self._load_patterns(self.pattern_path, self.class_dir)
        self._by_key: dict[str, BugPattern] = {}
        for pattern in self._patterns:
            self._index(pattern.bug_type, pattern)
            for alias in pattern.aliases:
                self._index(alias, pattern)

    @staticmethod
    def _load_patterns(path: Path, class_dir: Path | None = None) -> list[BugPattern]:
        records: list[dict[str, Any]] = []
        if class_dir and class_dir.exists():
            for class_file in sorted(class_dir.glob("*.json")):
                with class_file.open("r", encoding="utf-8") as fh:
                    payload = json.load(fh)
                class_records = payload.get("bug_patterns") if isinstance(payload, dict) else payload
                if not isinstance(class_records, list) or not class_records:
                    raise ValueError(f"knowledge class file has no bug_patterns: {class_file}")
                for item in class_records:
                    if isinstance(item, dict):
                        item = dict(item)
                        item.setdefault("class_file", str(class_file.relative_to(class_file.parents[2])))
                        records.append(item)
        else:
            if not path.exists():
                raise FileNotFoundError(f"knowledge graph pattern file not found: {path}")
            with path.open("r", encoding="utf-8") as fh:
                payload = json.load(fh)
            raw_records = payload.get("bug_patterns") if isinstance(payload, dict) else payload
            if not isinstance(raw_records, list) or not raw_records:
                raise ValueError("knowledge graph must contain non-empty bug_patterns list")
            records = [dict(item) for item in raw_records if isinstance(item, dict) and "signals" in item]
        if not records:
            raise ValueError("knowledge graph produced zero valid bug patterns")
        patterns = [BugPattern.from_dict(item) for item in records]
        duplicates = _duplicates(p.bug_type for p in patterns)
        if duplicates:
            raise ValueError(f"duplicate bug patterns: {', '.join(sorted(duplicates))}")
        return patterns

    def _index(self, key: str, pattern: BugPattern) -> None:
        norm = normalize_bug_type(key)
        if not norm:
            return
        existing = self._by_key.get(norm)
        if existing is not None and existing.bug_type != pattern.bug_type:
            raise ValueError(f"knowledge graph alias collision for {key}: {existing.bug_type} vs {pattern.bug_type}")
        self._by_key[norm] = pattern

    def get(self, bug_type: str) -> BugPattern:
        try:
            return self._by_key[normalize_bug_type(bug_type)]
        except KeyError as exc:
            raise KeyError(f"unknown bug type: {bug_type}") from exc

    def maybe_get(self, bug_type: str | None) -> BugPattern | None:
        if not bug_type:
            return None
        return self._by_key.get(normalize_bug_type(bug_type))

    def all_patterns(self) -> tuple[BugPattern, ...]:
        return tuple(self._patterns)

    def validate_complete(self) -> None:
        for pattern in self._patterns:
            for field_name in REQUIRED_RULE_FIELDS:
                value = getattr(pattern, field_name)
                if not value:
                    raise ValueError(f"{pattern.bug_type} missing {field_name}")

    def enrich_probe_plan(self, probe_plan: dict[str, Any], bug_type: str | None = None) -> dict[str, Any]:
        """Return a copy of a probe plan with canonical knowledge rules attached."""
        out = dict(probe_plan)
        pattern = self.maybe_get(bug_type or out.get("bug_type") or out.get("probe_type") or out.get("category"))
        if pattern is None:
            return out
        out.setdefault("bug_type", pattern.bug_type)
        out["knowledge"] = pattern.planning_context()
        out.setdefault("markers", {})
        if isinstance(out["markers"], dict):
            out["markers"].setdefault("confirmed_requires", list(pattern.confirmed_requires))
            out["markers"].setdefault("false_positive_rules", list(pattern.false_positive_rules))
            out["markers"].setdefault("false_positive_signals", list(pattern.false_positive_signals))
            out["markers"].setdefault("evidence_requirements", list(pattern.evidence_requirements))
            out["markers"].setdefault("blocked_actions", list(pattern.blocked_actions))
        return out


def normalize_bug_type(value: str) -> str:
    return str(value or "").strip().upper().replace("-", "_").replace(" ", "_")


@lru_cache(maxsize=1)
def get_security_knowledge_graph() -> SecurityKnowledgeGraph:
    graph = SecurityKnowledgeGraph()
    graph.validate_complete()
    return graph


def _non_empty_str_list(value: Any) -> bool:
    return isinstance(value, list) and any(str(item).strip() for item in value)


def _duplicates(values: Iterable[str]) -> set[str]:
    seen: set[str] = set()
    dupes: set[str] = set()
    for value in values:
        if value in seen:
            dupes.add(value)
        seen.add(value)
    return dupes
