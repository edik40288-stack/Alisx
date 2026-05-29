from __future__ import annotations

"""Structured updater for ALISX security knowledge.

New vulnerability knowledge must enter the system as typed rules, not prose.
The updater writes validated bug-pattern records into the data-backed knowledge
class files consumed by :mod:`alisx.knowledge.security_knowledge_graph` and can
also append matching false-positive rules consumed by DecisionEngine.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from alisx.knowledge.false_positive_rules import FalsePositiveRule
from alisx.knowledge.security_knowledge_graph import (
    BugPattern,
    SecurityKnowledgeGraph,
    normalize_bug_type,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KNOWLEDGE_DIR = PROJECT_ROOT / "data" / "knowledge"
DEFAULT_CLASS_DIR = DEFAULT_KNOWLEDGE_DIR / "classes"
DEFAULT_MANIFEST_PATH = DEFAULT_KNOWLEDGE_DIR / "bug_patterns.json"
DEFAULT_FALSE_POSITIVE_PATH = DEFAULT_KNOWLEDGE_DIR / "false_positive_rules.json"

STRUCTURED_UPDATE_FIELDS = (
    "signal",
    "probe",
    "evidence_rule",
    "false_positive_rule",
)


@dataclass(frozen=True)
class KnowledgeUpdateResult:
    bug_type: str
    category: str
    class_file: str
    added: bool
    updated: bool = False
    false_positive_rules_added: tuple[str, ...] = ()
    graph_validated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "bug_type": self.bug_type,
            "category": self.category,
            "class_file": self.class_file,
            "added": self.added,
            "updated": self.updated,
            "false_positive_rules_added": list(self.false_positive_rules_added),
            "graph_validated": self.graph_validated,
        }


@dataclass(frozen=True)
class KnowledgeUpdate:
    bug_type: str
    category: str
    signal: tuple[str, ...]
    probe: tuple[str, ...]
    evidence_rule: tuple[str, ...]
    false_positive_rule: tuple[str, ...]
    verification: tuple[str, ...] = ()
    refutation: tuple[str, ...] = ()
    confirmed_requires: tuple[str, ...] = ()
    blocked_actions: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    safe_methods: tuple[str, ...] = ()
    default_safety_classification: str = "SAFE_METADATA"
    false_positive_rules: tuple[dict[str, Any], ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "KnowledgeUpdate":
        missing = [field for field in STRUCTURED_UPDATE_FIELDS if not _non_empty_list(raw.get(field))]
        if missing:
            raise ValueError(
                "knowledge updates must be structured and include: " + ", ".join(STRUCTURED_UPDATE_FIELDS)
            )
        bug_type = normalize_bug_type(str(raw.get("bug_type") or raw.get("type") or ""))
        if not bug_type:
            raise ValueError("knowledge update missing bug_type")
        category = _slug(raw.get("category") or "custom")
        known = {
            "bug_type", "type", "category", "signal", "signals", "probe", "probe_strategy",
            "evidence_rule", "evidence_requirements", "false_positive_rule", "false_positive_rules",
            "verification", "verification_strategy", "refutation", "refutation_strategy",
            "confirmed_requires", "blocked_actions", "aliases", "safe_methods", "default_safety_classification",
        }
        fp_structured = tuple(dict(item) for item in raw.get("false_positive_rules") or [] if isinstance(item, Mapping))
        return cls(
            bug_type=bug_type,
            category=category,
            signal=_strings(raw.get("signal") or raw.get("signals")),
            probe=_strings(raw.get("probe") or raw.get("probe_strategy")),
            evidence_rule=_strings(raw.get("evidence_rule") or raw.get("evidence_requirements")),
            false_positive_rule=_strings(raw.get("false_positive_rule")),
            verification=_strings(raw.get("verification") or raw.get("verification_strategy") or raw.get("probe")),
            refutation=_strings(raw.get("refutation") or raw.get("refutation_strategy") or raw.get("false_positive_rule")),
            confirmed_requires=_strings(raw.get("confirmed_requires") or raw.get("evidence_rule")),
            blocked_actions=_strings(raw.get("blocked_actions") or ["destructive mutation without explicit authorization"]),
            aliases=_strings(raw.get("aliases")),
            safe_methods=tuple(s.upper() for s in _strings(raw.get("safe_methods"))),
            default_safety_classification=str(raw.get("default_safety_classification") or "SAFE_METADATA"),
            false_positive_rules=fp_structured,
            metadata={str(k): v for k, v in raw.items() if k not in known},
        )

    def to_bug_pattern_dict(self) -> dict[str, Any]:
        record = {
            "bug_type": self.bug_type,
            "aliases": list(self.aliases),
            "signals": list(self.signal),
            "probe_strategy": list(self.probe),
            "verification_strategy": list(self.verification or self.probe),
            "refutation_strategy": list(self.refutation or self.false_positive_rule),
            "false_positive_rules": list(self.false_positive_rule),
            "false_positive_signals": list(self.false_positive_rule),
            "confirmed_requires": list(self.confirmed_requires or self.evidence_rule),
            "evidence_requirements": list(self.evidence_rule),
            "blocked_actions": list(self.blocked_actions),
            "safe_methods": list(self.safe_methods),
            "default_safety_classification": self.default_safety_classification,
            "category": self.category,
            **dict(self.metadata),
        }
        # Reuse canonical validation so updater cannot write malformed patterns.
        BugPattern.from_dict(record)
        return record


class KnowledgeUpdater:
    """Add or update structured bug patterns without engine-code changes."""

    def __init__(
        self,
        *,
        knowledge_dir: str | Path | None = None,
        manifest_path: str | Path | None = None,
        false_positive_path: str | Path | None = None,
    ) -> None:
        self.knowledge_dir = Path(knowledge_dir) if knowledge_dir else DEFAULT_KNOWLEDGE_DIR
        self.class_dir = self.knowledge_dir / "classes"
        self.manifest_path = Path(manifest_path) if manifest_path else self.knowledge_dir / "bug_patterns.json"
        self.false_positive_path = Path(false_positive_path) if false_positive_path else self.knowledge_dir / "false_positive_rules.json"

    def add_pattern(self, update: Mapping[str, Any] | KnowledgeUpdate, *, replace: bool = False) -> KnowledgeUpdateResult:
        parsed = update if isinstance(update, KnowledgeUpdate) else KnowledgeUpdate.from_mapping(update)
        pattern_record = parsed.to_bug_pattern_dict()
        self.class_dir.mkdir(parents=True, exist_ok=True)
        class_file = self.class_dir / f"{parsed.category}.json"
        payload = self._read_class_payload(class_file, parsed.category)
        records = list(payload.get("bug_patterns") or [])
        idx = next((i for i, item in enumerate(records) if normalize_bug_type(item.get("bug_type")) == parsed.bug_type), None)
        added = idx is None
        updated = False
        if idx is None:
            records.append(pattern_record)
        elif replace:
            records[idx] = pattern_record
            updated = True
        else:
            raise ValueError(f"bug pattern already exists: {parsed.bug_type}; pass replace=True to update")
        payload["bug_patterns"] = sorted(records, key=lambda item: normalize_bug_type(item.get("bug_type")))
        self._write_json(class_file, payload)
        self._sync_manifest(parsed.category, class_file, payload["bug_patterns"])
        fp_ids = self._append_false_positive_rules(parsed)
        # Validate the real loader path, proving engines can consume this without code changes.
        graph = SecurityKnowledgeGraph(pattern_path=self.manifest_path)
        graph.validate_complete()
        graph.get(parsed.bug_type)
        return KnowledgeUpdateResult(
            bug_type=parsed.bug_type,
            category=parsed.category,
            class_file=str(class_file.relative_to(self.knowledge_dir)),
            added=added,
            updated=updated,
            false_positive_rules_added=fp_ids,
            graph_validated=True,
        )

    def _read_class_payload(self, path: Path, category: str) -> dict[str, Any]:
        if not path.exists():
            return {"version": "1.0", "category": category, "bug_patterns": []}
        with path.open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        if not isinstance(payload, dict):
            raise ValueError(f"knowledge class file must be an object: {path}")
        payload.setdefault("version", "1.0")
        payload.setdefault("category", category)
        payload.setdefault("bug_patterns", [])
        return payload

    def _sync_manifest(self, category: str, class_file: Path, records: list[dict[str, Any]]) -> None:
        if self.manifest_path.exists():
            with self.manifest_path.open("r", encoding="utf-8") as fh:
                manifest = json.load(fh)
        else:
            manifest = {"version": "2.0", "source": "data/knowledge/classes", "bug_patterns": []}
        entries = list(manifest.get("bug_patterns") or [])
        rel_file = str(class_file.relative_to(self.knowledge_dir))
        bug_types = sorted({normalize_bug_type(item.get("bug_type")) for item in records if item.get("bug_type")})
        for entry in entries:
            if entry.get("category") == category or entry.get("file") == rel_file:
                entry["category"] = category
                entry["file"] = rel_file
                entry["bug_types"] = bug_types
                break
        else:
            entries.append({"category": category, "file": rel_file, "bug_types": bug_types})
        manifest["bug_patterns"] = sorted(entries, key=lambda item: str(item.get("category")))
        self._write_json(self.manifest_path, manifest)

    def _append_false_positive_rules(self, update: KnowledgeUpdate) -> tuple[str, ...]:
        if not update.false_positive_rules:
            return ()
        if self.false_positive_path.exists():
            with self.false_positive_path.open("r", encoding="utf-8") as fh:
                payload = json.load(fh)
        else:
            payload = {"version": "1.0", "rules": []}
        rules = list(payload.get("rules") or [])
        existing = {str(rule.get("rule_id")) for rule in rules if isinstance(rule, dict)}
        added: list[str] = []
        for raw_rule in update.false_positive_rules:
            rule = dict(raw_rule)
            rule.setdefault("bug_types", [update.bug_type])
            # Canonical validation: cannot add FP that confirms a finding.
            validated = FalsePositiveRule.from_dict(rule)
            if validated.rule_id in existing:
                continue
            rules.append(rule)
            existing.add(validated.rule_id)
            added.append(validated.rule_id)
        payload["rules"] = rules
        self._write_json(self.false_positive_path, payload)
        return tuple(added)

    @staticmethod
    def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")


def add_security_knowledge(update: Mapping[str, Any], *, replace: bool = False) -> KnowledgeUpdateResult:
    return KnowledgeUpdater().add_pattern(update, replace=replace)


def _strings(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        values = [value]
    else:
        values = list(value) if isinstance(value, (list, tuple, set)) else [value]
    return tuple(str(item).strip() for item in values if str(item).strip())


def _non_empty_list(value: Any) -> bool:
    return bool(_strings(value))


def _slug(value: Any) -> str:
    slug = str(value or "custom").strip().lower().replace(" ", "_").replace("-", "_")
    return "".join(ch for ch in slug if ch.isalnum() or ch == "_") or "custom"
