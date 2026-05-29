from __future__ import annotations

"""Persistent experience memory for ALISX.

This module records what worked and what was noisy across previous runs.  It is
intentionally advisory: it can influence planning/priority, but it never returns
or upgrades final security decisions.  Final verdict authority stays with
DecisionEngine.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

DEFAULT_MEMORY_PATH = Path("data/learning/experience_memory.json")
CONFIRMED_STATUSES = {"CONFIRMED"}
REFUTED_STATUSES = {"REFUTED"}
FP_MARKERS = {"false_positive", "public_object", "nonce_only_diff", "version_only_cve", "missing_csp_only"}


@dataclass(frozen=True)
class ProbeExperience:
    fingerprint: str
    probe_type: str
    bug_type: str
    outcome: str
    pattern: str
    path_template: str
    evidence_refs: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    last_seen: str = ""
    count: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "probe_type": self.probe_type,
            "bug_type": self.bug_type,
            "outcome": self.outcome,
            "pattern": self.pattern,
            "path_template": self.path_template,
            "evidence_refs": list(self.evidence_refs),
            "reasons": list(self.reasons),
            "last_seen": self.last_seen,
            "count": int(self.count),
        }


@dataclass(frozen=True)
class MemoryAdvice:
    fingerprint: str
    score_delta: int = 0
    queue_hint: str = "normal"
    reasons: list[str] = field(default_factory=list)
    matched_patterns: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "score_delta": self.score_delta,
            "queue_hint": self.queue_hint,
            "reasons": list(self.reasons),
            "matched_patterns": list(self.matched_patterns),
        }


class ExperienceMemory:
    """Data-backed store for successful, failed, and noisy probe patterns."""

    def __init__(self, path: str | Path = DEFAULT_MEMORY_PATH) -> None:
        self.path = Path(path)
        self.data = _empty_memory()

    @classmethod
    def load(cls, path: str | Path = DEFAULT_MEMORY_PATH) -> "ExperienceMemory":
        memory = cls(path)
        if memory.path.exists():
            try:
                loaded = json.loads(memory.path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                loaded = _empty_memory()
            memory.data = _normalize_memory(loaded)
        return memory

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8")

    def record_probe_outcome(
        self,
        probe: dict[str, Any],
        outcome: str,
        *,
        evidence_refs: Iterable[str] | None = None,
        reasons: Iterable[str] | None = None,
        replay_error: str | None = None,
        false_positive: bool | None = None,
        autosave: bool = False,
    ) -> ProbeExperience:
        outcome_norm = str(outcome or "INCONCLUSIVE").upper()
        fp = self.fingerprint(probe)
        now = datetime.now(timezone.utc).isoformat()
        exp = ProbeExperience(
            fingerprint=fp,
            probe_type=str(probe.get("probe_type") or probe.get("type") or "unknown"),
            bug_type=str(probe.get("bug_type") or probe.get("type") or probe.get("hypothesis_type") or "unknown"),
            outcome=outcome_norm,
            pattern=_pattern_name(probe),
            path_template=_path_template(probe),
            evidence_refs=list(evidence_refs or probe.get("evidence_refs") or []),
            reasons=list(reasons or []),
            last_seen=now,
            count=1,
        )
        bucket = self._bucket(outcome_norm, exp.reasons, replay_error=replay_error, false_positive=false_positive)
        _upsert(self.data[bucket], exp)
        self.data["stats"]["total_records"] = int(self.data["stats"].get("total_records") or 0) + 1
        self.data["stats"]["updated_at"] = now
        if autosave:
            self.save()
        return exp

    def record_confirmed(self, probe: dict[str, Any], *, evidence_refs: Iterable[str] | None = None, reasons: Iterable[str] | None = None) -> ProbeExperience:
        return self.record_probe_outcome(probe, "CONFIRMED", evidence_refs=evidence_refs, reasons=reasons)

    def record_false_positive(self, probe: dict[str, Any], *, reasons: Iterable[str] | None = None) -> ProbeExperience:
        return self.record_probe_outcome(probe, "REFUTED", reasons=list(reasons or ["false_positive"]), false_positive=True)

    def record_replay_failure(self, probe: dict[str, Any], error: str, *, reasons: Iterable[str] | None = None) -> ProbeExperience:
        return self.record_probe_outcome(probe, "ERROR", replay_error=error, reasons=list(reasons or [error]))

    def advise(self, probe: dict[str, Any]) -> MemoryAdvice:
        fp = self.fingerprint(probe)
        pattern = _pattern_name(probe)
        path_template = _path_template(probe)
        reasons: list[str] = []
        matched: list[str] = []
        delta = 0

        for item in self.data.get("confirmed_patterns", []):
            if _matches(item, fp, pattern, path_template):
                delta += 12
                reasons.append("previously_confirmed_pattern")
                matched.append(str(item.get("pattern") or item.get("fingerprint")))
        for item in self.data.get("successful_probes", []):
            if _matches(item, fp, pattern, path_template):
                delta += 6
                reasons.append("previously_successful_probe")
                matched.append(str(item.get("pattern") or item.get("fingerprint")))
        for item in self.data.get("false_positive_patterns", []):
            if _matches(item, fp, pattern, path_template):
                delta -= 25
                reasons.append("known_false_positive_pattern")
                matched.append(str(item.get("pattern") or item.get("fingerprint")))
        for item in self.data.get("failed_probes", []):
            if _matches(item, fp, pattern, path_template):
                delta -= 8
                reasons.append("previously_failed_probe")
                matched.append(str(item.get("pattern") or item.get("fingerprint")))
        for item in self.data.get("replay_failures", []):
            if _matches(item, fp, pattern, path_template):
                delta -= 10
                reasons.append("previous_replay_failure")
                matched.append(str(item.get("pattern") or item.get("fingerprint")))

        queue = "high" if delta >= 12 else "low" if delta <= -20 else "normal"
        return MemoryAdvice(fingerprint=fp, score_delta=max(-40, min(30, delta)), queue_hint=queue, reasons=_dedupe(reasons), matched_patterns=_dedupe(matched))

    def apply_to_probes(self, probes: Iterable[dict[str, Any]] | dict[str, Any] | None) -> list[dict[str, Any]]:
        items = _probe_list(probes)
        enriched: list[dict[str, Any]] = []
        for probe in items:
            item = dict(probe)
            advice = self.advise(item)
            base_priority = int(item.get("priority") or 50)
            item["priority"] = max(0, min(100, base_priority + advice.score_delta))
            item["experience_memory"] = advice.to_dict()
            if advice.queue_hint != "normal":
                item["priority_queue"] = advice.queue_hint
            enriched.append(item)
        return sorted(enriched, key=lambda p: int(p.get("priority") or 0), reverse=True)

    def fingerprint(self, probe: dict[str, Any]) -> str:
        basis = {
            "probe_type": probe.get("probe_type") or probe.get("type"),
            "bug_type": probe.get("bug_type") or probe.get("hypothesis_type") or probe.get("type"),
            "method": _method(probe),
            "path_template": _path_template(probe),
            "mutation_keys": sorted((probe.get("mutation") or {}).keys()) if isinstance(probe.get("mutation"), dict) else [],
            "confirmed_conditions": sorted(probe.get("confirmed_conditions") or []),
        }
        raw = json.dumps(basis, sort_keys=True, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _bucket(self, outcome: str, reasons: list[str], *, replay_error: str | None, false_positive: bool | None) -> str:
        reason_text = " ".join(str(r).lower() for r in reasons)
        if replay_error:
            return "replay_failures"
        if false_positive or any(marker in reason_text for marker in FP_MARKERS):
            return "false_positive_patterns"
        if outcome in CONFIRMED_STATUSES:
            return "confirmed_patterns"
        if outcome in REFUTED_STATUSES:
            return "refuted_patterns"
        if outcome == "ERROR":
            return "failed_probes"
        return "failed_probes"


def load_experience_memory(path: str | Path = DEFAULT_MEMORY_PATH) -> ExperienceMemory:
    return ExperienceMemory.load(path)


def apply_experience_memory(probes: Iterable[dict[str, Any]] | dict[str, Any] | None, *, path: str | Path = DEFAULT_MEMORY_PATH) -> list[dict[str, Any]]:
    return ExperienceMemory.load(path).apply_to_probes(probes)


def _empty_memory() -> dict[str, Any]:
    return {
        "version": 1,
        "successful_probes": [],
        "failed_probes": [],
        "replay_failures": [],
        "confirmed_patterns": [],
        "refuted_patterns": [],
        "false_positive_patterns": [],
        "stats": {"total_records": 0, "updated_at": None},
    }


def _normalize_memory(value: dict[str, Any]) -> dict[str, Any]:
    data = _empty_memory()
    if isinstance(value, dict):
        for key in data:
            if key == "stats":
                if isinstance(value.get(key), dict):
                    data[key].update(value[key])
            elif isinstance(value.get(key), list):
                data[key] = [dict(item) for item in value[key] if isinstance(item, dict)]
        data["version"] = int(value.get("version") or 1)
    return data


def _upsert(bucket: list[dict[str, Any]], exp: ProbeExperience) -> None:
    incoming = exp.to_dict()
    for item in bucket:
        if item.get("fingerprint") == exp.fingerprint:
            item["count"] = int(item.get("count") or 0) + 1
            item["last_seen"] = exp.last_seen
            item["evidence_refs"] = _dedupe(list(item.get("evidence_refs") or []) + exp.evidence_refs)
            item["reasons"] = _dedupe(list(item.get("reasons") or []) + exp.reasons)
            return
    bucket.append(incoming)


def _matches(item: dict[str, Any], fp: str, pattern: str, path_template: str) -> bool:
    return item.get("fingerprint") == fp or (item.get("pattern") == pattern and item.get("path_template") == path_template)


def _pattern_name(probe: dict[str, Any]) -> str:
    probe_type = str(probe.get("probe_type") or probe.get("type") or "unknown")
    bug_type = str(probe.get("bug_type") or probe.get("hypothesis_type") or probe.get("type") or "unknown")
    return f"{bug_type}:{probe_type}:{_method(probe)}"


def _method(probe: dict[str, Any]) -> str:
    baseline = probe.get("baseline_request") if isinstance(probe.get("baseline_request"), dict) else {}
    return str(baseline.get("method") or probe.get("method") or "GET").upper()


def _path_template(probe: dict[str, Any]) -> str:
    baseline = probe.get("baseline_request") if isinstance(probe.get("baseline_request"), dict) else {}
    raw = str(baseline.get("path") or baseline.get("url") or probe.get("endpoint") or probe.get("path") or "/")
    path = urlparse(raw).path or raw
    return _templated_path(path)


def _templated_path(path: str) -> str:
    parts = []
    for part in path.split("/"):
        lower = part.lower()
        if not part:
            parts.append(part); continue
        if any(token in lower for token in ("wallet_", "acct_", "user_", "tenant_", "order_", "txn_", "kyc_", "inv_")):
            parts.append("{id}")
        elif part.isdigit() or len(part) >= 16 and any(ch.isdigit() for ch in part):
            parts.append("{id}")
        else:
            parts.append(part)
    return "/".join(parts) or "/"


def _probe_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        if isinstance(value.get("probes"), list):
            return _probe_list(value.get("probes"))
        if isinstance(value.get("plans"), list):
            return _probe_list(value.get("plans"))
        return [dict(value)] if value else []
    if isinstance(value, Iterable) and not isinstance(value, (str, bytes)):
        return [dict(item) for item in value if isinstance(item, dict)]
    return []


def _dedupe(values: Iterable[Any]) -> list[Any]:
    seen: set[str] = set()
    out: list[Any] = []
    for value in values:
        key = str(value)
        if key not in seen:
            seen.add(key); out.append(value)
    return out
