from __future__ import annotations

"""Persistent strategy memory for ALISX.

Strategy memory stores techniques that improved replay/probe construction in
previous runs.  It is advisory only: it can suggest safe headers, likely source
map locations, owner-marker fields, or probe mutations, but it never executes a
request and never upgrades a finding to CONFIRMED.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

DEFAULT_STRATEGY_MEMORY_PATH = Path("data/learning/strategy_memory.json")


@dataclass(frozen=True)
class StrategyTechnique:
    id: str
    name: str
    triggers: list[str]
    improvements: list[dict[str, Any]]
    applies_to: list[str] = field(default_factory=list)
    safety: str = "advisory_safe"
    confidence: float = 0.7
    source: str = "strategy_memory"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "triggers": list(self.triggers),
            "improvements": [dict(item) for item in self.improvements],
            "applies_to": list(self.applies_to),
            "safety": self.safety,
            "confidence": float(self.confidence),
            "source": self.source,
        }


@dataclass(frozen=True)
class StrategyAdvice:
    suggestions: list[dict[str, Any]] = field(default_factory=list)
    matched_strategy_ids: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "suggestions": [dict(item) for item in self.suggestions],
            "matched_strategy_ids": list(self.matched_strategy_ids),
            "reasons": list(self.reasons),
        }


class StrategyMemory:
    """Canonical store for safe replay/probe improvement techniques."""

    def __init__(self, path: str | Path = DEFAULT_STRATEGY_MEMORY_PATH) -> None:
        self.path = Path(path)
        self.data = _default_memory()

    @classmethod
    def load(cls, path: str | Path = DEFAULT_STRATEGY_MEMORY_PATH) -> "StrategyMemory":
        memory = cls(path)
        if memory.path.exists():
            try:
                loaded = json.loads(memory.path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                loaded = _default_memory()
            memory.data = _normalize_memory(loaded)
        return memory

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8")

    def remember_strategy(
        self,
        *,
        name: str,
        triggers: Iterable[str],
        improvements: Iterable[dict[str, Any]],
        applies_to: Iterable[str] | None = None,
        confidence: float = 0.75,
        safety: str = "advisory_safe",
        autosave: bool = False,
    ) -> StrategyTechnique:
        technique = StrategyTechnique(
            id=_stable_id(name, list(triggers), list(applies_to or [])),
            name=str(name),
            triggers=_clean_list(triggers),
            improvements=[dict(item) for item in improvements if isinstance(item, dict)],
            applies_to=_clean_list(applies_to or []),
            confidence=max(0.0, min(1.0, float(confidence))),
            safety=str(safety or "advisory_safe"),
        )
        _upsert(self.data["strategies"], technique.to_dict())
        if autosave:
            self.save()
        return technique

    def suggest(self, artifact: dict[str, Any] | None = None, *, context: str = "probe") -> StrategyAdvice:
        item = dict(artifact or {})
        blob = _blob(item)
        suggestions: list[dict[str, Any]] = []
        matched: list[str] = []
        reasons: list[str] = []
        for strategy in self.data.get("strategies", []):
            applies_to = [str(x).lower() for x in strategy.get("applies_to") or []]
            if applies_to and str(context).lower() not in applies_to:
                continue
            triggers = [str(t).lower() for t in strategy.get("triggers") or []]
            if not triggers or not any(trigger in blob for trigger in triggers):
                continue
            matched.append(str(strategy.get("id") or strategy.get("name")))
            reasons.append(f"matched:{strategy.get('name')}")
            for improvement in strategy.get("improvements") or []:
                if isinstance(improvement, dict):
                    entry = dict(improvement)
                    entry.setdefault("strategy_id", strategy.get("id"))
                    entry.setdefault("source", "strategy_memory")
                    entry.setdefault("safe_advisory_only", True)
                    suggestions.append(entry)
        return StrategyAdvice(_dedupe_suggestions(suggestions), _dedupe(matched), _dedupe(reasons))

    def suggest_for_replay(self, replay_artifact: dict[str, Any] | None = None) -> StrategyAdvice:
        return self.suggest(replay_artifact, context="replay")

    def suggest_for_probe(self, probe: dict[str, Any] | None = None) -> StrategyAdvice:
        return self.suggest(probe, context="probe")

    def apply_to_probe(self, probe: dict[str, Any]) -> dict[str, Any]:
        item = dict(probe)
        advice = self.suggest_for_probe(item)
        if advice.suggestions:
            metadata = dict(item.get("metadata") or {})
            metadata["strategy_memory"] = advice.to_dict()
            item["metadata"] = metadata
        return item

    def apply_to_replay(self, replay_artifact: dict[str, Any]) -> dict[str, Any]:
        item = dict(replay_artifact)
        advice = self.suggest_for_replay(item)
        if advice.suggestions:
            item["strategy_memory"] = advice.to_dict()
            headers = dict(item.get("headers") or {})
            for suggestion in advice.suggestions:
                if suggestion.get("kind") == "header" and suggestion.get("name"):
                    headers.setdefault(str(suggestion["name"]), str(suggestion.get("value", "")))
            if headers:
                item["headers"] = headers
        return item


def load_strategy_memory(path: str | Path = DEFAULT_STRATEGY_MEMORY_PATH) -> StrategyMemory:
    return StrategyMemory.load(path)


def apply_strategy_memory_to_probe(probe: dict[str, Any], *, path: str | Path = DEFAULT_STRATEGY_MEMORY_PATH) -> dict[str, Any]:
    return StrategyMemory.load(path).apply_to_probe(probe)


def apply_strategy_memory_to_replay(replay_artifact: dict[str, Any], *, path: str | Path = DEFAULT_STRATEGY_MEMORY_PATH) -> dict[str, Any]:
    return StrategyMemory.load(path).apply_to_replay(replay_artifact)


def _default_memory() -> dict[str, Any]:
    return {
        "version": 1,
        "strategies": [
            {
                "id": "graphql_apollo_preflight",
                "name": "Apollo GraphQL preflight header",
                "triggers": ["graphql", "apollo", "operationname", "operationName", "/graphql"],
                "applies_to": ["replay", "probe"],
                "safety": "header_only_safe",
                "confidence": 0.9,
                "improvements": [
                    {"kind": "header", "name": "apollo-require-preflight", "value": "true", "reason": "Apollo GraphQL often requires the preflight header"},
                    {"kind": "header", "name": "content-type", "value": "application/json", "reason": "GraphQL replay should preserve JSON content type"},
                ],
                "source": "seed",
            },
            {
                "id": "nextjs_source_maps",
                "name": "Next.js source map locations",
                "triggers": ["next.js", "nextjs", "_next", "source map", "sourcemap"],
                "applies_to": ["probe"],
                "safety": "read_only_path_hint",
                "confidence": 0.82,
                "improvements": [
                    {"kind": "candidate_path", "path": "/_next/static/**/*.js.map", "reason": "Next.js source maps are commonly under /_next/static"}
                ],
                "source": "seed",
            },
            {
                "id": "wallet_owner_markers",
                "name": "Wallet owner marker fields",
                "triggers": ["wallet", "wallet_id", "account", "accountid", "userid", "owner"],
                "applies_to": ["probe"],
                "safety": "evidence_marker_hint",
                "confidence": 0.86,
                "improvements": [
                    {"kind": "owner_marker_field", "fields": ["accountId", "userId", "ownerId"], "reason": "Wallet ownership markers often use accountId/userId fields"}
                ],
                "source": "seed",
            },
        ],
    }


def _normalize_memory(value: dict[str, Any]) -> dict[str, Any]:
    data = _default_memory()
    if not isinstance(value, dict):
        return data
    custom = []
    for item in value.get("strategies") or []:
        if isinstance(item, dict):
            custom.append(dict(item))
    data["version"] = int(value.get("version") or 1)
    for item in custom:
        _upsert(data["strategies"], item)
    return data


def _upsert(bucket: list[dict[str, Any]], item: dict[str, Any]) -> None:
    sid = str(item.get("id") or _stable_id(item.get("name"), item.get("triggers"), item.get("applies_to")))
    item["id"] = sid
    for index, existing in enumerate(bucket):
        if existing.get("id") == sid:
            bucket[index] = {**existing, **item}
            return
    bucket.append(item)


def _stable_id(*parts: Any) -> str:
    text = json.dumps(parts, sort_keys=True, default=str).lower()
    import hashlib

    return "strategy_" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _blob(item: dict[str, Any]) -> str:
    path = str(item.get("path") or item.get("url") or "")
    parsed_path = urlparse(path).path if path else ""
    return json.dumps(item, sort_keys=True, default=str).lower() + " " + parsed_path.lower()


def _clean_list(values: Iterable[str]) -> list[str]:
    return _dedupe(str(v) for v in values if str(v or "").strip())


def _dedupe(values: Iterable[Any]) -> list[Any]:
    seen: set[str] = set()
    out: list[Any] = []
    for value in values:
        key = str(value)
        if key not in seen:
            seen.add(key)
            out.append(value)
    return out


def _dedupe_suggestions(values: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in values:
        key = json.dumps(item, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out
