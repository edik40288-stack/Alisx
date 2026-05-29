from __future__ import annotations

"""Persistent memory for recurring false positives.

FalsePositiveMemory is advisory and suppressive only: it can lower priority,
mark a probe as known-noisy, or explain why a repeated candidate should be
skipped.  It never creates or upgrades a final decision.
"""

import hashlib
import json
from dataclasses import dataclass, field as dc_field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

DEFAULT_FALSE_POSITIVE_MEMORY_PATH = Path("data/learning/false_positive_memory.json")

KNOWN_FP_TYPES = {
    "endpoint_public",
    "diff_meaningless",
    "response_shared",
    "field_not_sensitive",
    "cors_public_only",
}


@dataclass(frozen=True)
class FalsePositivePattern:
    fingerprint: str
    pattern_type: str
    path_template: str
    method: str = "GET"
    field: str | None = None
    evidence: list[str] = dc_field(default_factory=list)
    reasons: list[str] = dc_field(default_factory=list)
    count: int = 1
    last_seen: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "pattern_type": self.pattern_type,
            "path_template": self.path_template,
            "method": self.method,
            "field": self.field,
            "evidence": list(self.evidence),
            "reasons": list(self.reasons),
            "count": int(self.count),
            "last_seen": self.last_seen,
        }


@dataclass(frozen=True)
class FalsePositiveAdvice:
    fingerprint: str
    suppress: bool = False
    score_delta: int = 0
    queue_hint: str = "normal"
    reasons: list[str] = dc_field(default_factory=list)
    matched_patterns: list[str] = dc_field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "suppress": self.suppress,
            "score_delta": self.score_delta,
            "queue_hint": self.queue_hint,
            "reasons": list(self.reasons),
            "matched_patterns": list(self.matched_patterns),
        }


class FalsePositiveMemory:
    """Data-backed store for false-positive patterns seen in previous runs."""

    def __init__(self, path: str | Path = DEFAULT_FALSE_POSITIVE_MEMORY_PATH) -> None:
        self.path = Path(path)
        self.data = _empty_memory()

    @classmethod
    def load(cls, path: str | Path = DEFAULT_FALSE_POSITIVE_MEMORY_PATH) -> "FalsePositiveMemory":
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

    def record(
        self,
        candidate: dict[str, Any],
        pattern_type: str,
        *,
        field: str | None = None,
        evidence: Iterable[str] | None = None,
        reasons: Iterable[str] | None = None,
        autosave: bool = False,
    ) -> FalsePositivePattern:
        pattern_type_norm = _normalize_pattern_type(pattern_type, candidate)
        fp = self.fingerprint(candidate, pattern_type=pattern_type_norm, field=field)
        now = datetime.now(timezone.utc).isoformat()
        pattern = FalsePositivePattern(
            fingerprint=fp,
            pattern_type=pattern_type_norm,
            path_template=_path_template(candidate),
            method=_method(candidate),
            field=field or _field(candidate),
            evidence=list(evidence or candidate.get("evidence_refs") or []),
            reasons=list(reasons or [pattern_type_norm]),
            count=1,
            last_seen=now,
        )
        _upsert(self.data["patterns"], pattern)
        self.data["stats"]["total_records"] = int(self.data["stats"].get("total_records") or 0) + 1
        self.data["stats"]["updated_at"] = now
        if autosave:
            self.save()
        return pattern

    def record_endpoint_public(self, candidate: dict[str, Any], **kwargs: Any) -> FalsePositivePattern:
        return self.record(candidate, "endpoint_public", **kwargs)

    def record_diff_meaningless(self, candidate: dict[str, Any], **kwargs: Any) -> FalsePositivePattern:
        return self.record(candidate, "diff_meaningless", **kwargs)

    def record_response_shared(self, candidate: dict[str, Any], **kwargs: Any) -> FalsePositivePattern:
        return self.record(candidate, "response_shared", **kwargs)

    def record_field_not_sensitive(self, candidate: dict[str, Any], *, field: str | None = None, **kwargs: Any) -> FalsePositivePattern:
        return self.record(candidate, "field_not_sensitive", field=field, **kwargs)

    def record_cors_public_only(self, candidate: dict[str, Any], **kwargs: Any) -> FalsePositivePattern:
        return self.record(candidate, "cors_public_only", **kwargs)

    def advise(self, candidate: dict[str, Any]) -> FalsePositiveAdvice:
        candidate_path = _path_template(candidate)
        candidate_method = _method(candidate)
        candidate_field = _field(candidate)
        inferred_type = _infer_pattern_type(candidate)
        fingerprints = {
            self.fingerprint(candidate, pattern_type=inferred_type, field=candidate_field),
            self.fingerprint(candidate, pattern_type="any", field=candidate_field),
            *{self.fingerprint(candidate, pattern_type=pattern_type, field=candidate_field) for pattern_type in KNOWN_FP_TYPES},
        }
        reasons: list[str] = []
        matched: list[str] = []

        for item in self.data.get("patterns", []):
            if not isinstance(item, dict):
                continue
            if _matches(item, fingerprints, candidate_path, candidate_method, inferred_type, candidate_field):
                pattern_type = str(item.get("pattern_type") or "false_positive")
                reasons.append(f"known_{pattern_type}")
                matched.append(str(item.get("fingerprint") or pattern_type))

        suppress = bool(reasons)
        return FalsePositiveAdvice(
            fingerprint=next(iter(fingerprints)),
            suppress=suppress,
            score_delta=-60 if suppress else 0,
            queue_hint="suppressed" if suppress else "normal",
            reasons=_dedupe(reasons),
            matched_patterns=_dedupe(matched),
        )

    def suppress_known_false_positives(self, probes: Iterable[dict[str, Any]] | dict[str, Any] | None) -> list[dict[str, Any]]:
        enriched: list[dict[str, Any]] = []
        for probe in _probe_list(probes):
            item = dict(probe)
            advice = self.advise(item)
            item["false_positive_memory"] = advice.to_dict()
            if advice.suppress:
                item["known_false_positive"] = True
                item["skip_reason"] = ";".join(advice.reasons)
                item["priority_queue"] = "suppressed"
                item["priority"] = max(0, int(item.get("priority") or 50) + advice.score_delta)
            enriched.append(item)
        return enriched

    def fingerprint(self, candidate: dict[str, Any], *, pattern_type: str | None = None, field: str | None = None) -> str:
        basis = {
            "pattern_type": pattern_type or _infer_pattern_type(candidate),
            "method": _method(candidate),
            "path_template": _path_template(candidate),
            "field": field or _field(candidate),
        }
        raw = json.dumps(basis, sort_keys=True, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def load_false_positive_memory(path: str | Path = DEFAULT_FALSE_POSITIVE_MEMORY_PATH) -> FalsePositiveMemory:
    return FalsePositiveMemory.load(path)


def apply_false_positive_memory(probes: Iterable[dict[str, Any]] | dict[str, Any] | None, *, path: str | Path = DEFAULT_FALSE_POSITIVE_MEMORY_PATH) -> list[dict[str, Any]]:
    return FalsePositiveMemory.load(path).suppress_known_false_positives(probes)


def _empty_memory() -> dict[str, Any]:
    return {"version": 1, "patterns": [], "stats": {"total_records": 0, "updated_at": None}}


def _normalize_memory(value: dict[str, Any]) -> dict[str, Any]:
    data = _empty_memory()
    if isinstance(value, dict):
        data["version"] = int(value.get("version") or 1)
        if isinstance(value.get("patterns"), list):
            data["patterns"] = [dict(item) for item in value["patterns"] if isinstance(item, dict)]
        if isinstance(value.get("stats"), dict):
            data["stats"].update(value["stats"])
    return data


def _upsert(bucket: list[dict[str, Any]], pattern: FalsePositivePattern) -> None:
    incoming = pattern.to_dict()
    for item in bucket:
        if item.get("fingerprint") == pattern.fingerprint:
            item["count"] = int(item.get("count") or 0) + 1
            item["last_seen"] = pattern.last_seen
            item["evidence"] = _dedupe(list(item.get("evidence") or []) + pattern.evidence)
            item["reasons"] = _dedupe(list(item.get("reasons") or []) + pattern.reasons)
            return
    bucket.append(incoming)


def _matches(item: dict[str, Any], fingerprints: set[str], path_template: str, method: str, inferred_type: str, field: str | None) -> bool:
    if item.get("fingerprint") in fingerprints:
        return True
    if item.get("path_template") != path_template:
        return False
    item_type = str(item.get("pattern_type") or "")
    if item_type not in {inferred_type, "any"}:
        return False
    if str(item.get("method") or method).upper() != method:
        return False
    item_field = item.get("field")
    return not item_field or not field or item_field == field


def _normalize_pattern_type(pattern_type: str, candidate: dict[str, Any]) -> str:
    value = str(pattern_type or _infer_pattern_type(candidate)).lower().strip().replace(" ", "_").replace("-", "_")
    return value if value in KNOWN_FP_TYPES else _infer_pattern_type(candidate)


def _infer_pattern_type(candidate: dict[str, Any]) -> str:
    blob = str(candidate).lower()
    metadata = candidate.get("metadata") if isinstance(candidate.get("metadata"), dict) else {}
    if "cors" in blob and ("public" in blob or "wildcard" in blob) and "private" not in blob:
        return "cors_public_only"
    if candidate.get("public") or candidate.get("is_public") or metadata.get("public") or "public object" in blob:
        return "endpoint_public"
    if candidate.get("shared_response") or metadata.get("shared_response") or "same anonymous response" in blob or "response shared" in blob:
        return "response_shared"
    if candidate.get("only_nonce_diff") or metadata.get("only_nonce_diff") or "nonce" in blob and "diff" in blob:
        return "diff_meaningless"
    if candidate.get("field_not_sensitive") or metadata.get("field_not_sensitive") or "not sensitive" in blob:
        return "field_not_sensitive"
    return "endpoint_public"


def _method(candidate: dict[str, Any]) -> str:
    baseline = candidate.get("baseline_request") if isinstance(candidate.get("baseline_request"), dict) else {}
    return str(baseline.get("method") or candidate.get("method") or "GET").upper()


def _path_template(candidate: dict[str, Any]) -> str:
    baseline = candidate.get("baseline_request") if isinstance(candidate.get("baseline_request"), dict) else {}
    raw = str(baseline.get("path") or baseline.get("url") or candidate.get("endpoint") or candidate.get("path") or candidate.get("url") or "/")
    path = urlparse(raw).path or raw
    return _templated_path(path)


def _templated_path(path: str) -> str:
    parts: list[str] = []
    for part in path.split("/"):
        lower = part.lower()
        if not part:
            parts.append(part)
        elif any(token in lower for token in ("wallet_", "acct_", "user_", "tenant_", "order_", "txn_", "kyc_", "inv_")):
            parts.append("{id}")
        elif part.isdigit() or (len(part) >= 16 and any(ch.isdigit() for ch in part)):
            parts.append("{id}")
        else:
            parts.append(part)
    return "/".join(parts) or "/"


def _field(candidate: dict[str, Any]) -> str | None:
    metadata = candidate.get("metadata") if isinstance(candidate.get("metadata"), dict) else {}
    field = candidate.get("field") or metadata.get("field") or metadata.get("diff_field")
    return str(field) if field else None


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
            seen.add(key)
            out.append(value)
    return out
