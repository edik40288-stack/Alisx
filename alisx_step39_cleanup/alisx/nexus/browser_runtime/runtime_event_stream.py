from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class RuntimeEventStream:
    events: list[dict[str, Any]] = field(default_factory=list)
    storage_snapshots: list[dict[str, Any]] = field(default_factory=list)
    dom_snapshots: list[dict[str, Any]] = field(default_factory=list)
    source_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_runtime_event(item: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    event_type = item.get("type") or item.get("event_type") or item.get("name")
    if not event_type:
        return None
    data = item.get("data")
    if data is None:
        data = {k: v for k, v in item.items() if k not in {"type", "event_type", "name", "ts", "timestamp", "url"}}
    return {
        "type": str(event_type),
        "ts": item.get("ts") or item.get("timestamp"),
        "url": str(item.get("url") or item.get("page_url") or ""),
        "data": data if isinstance(data, (dict, list, str, int, float, bool)) or data is None else str(data),
    }


def build_event_stream(raw_values: Iterable[Any], *, source_files: Iterable[str] = ()) -> RuntimeEventStream:
    events: list[dict[str, Any]] = []
    storage: list[dict[str, Any]] = []
    dom: list[dict[str, Any]] = []
    for value in raw_values:
        for item in _walk(value):
            if isinstance(item, dict):
                if "__ALISX_RUNTIME__" in item:
                    runtime = item.get("__ALISX_RUNTIME__") or {}
                    events.extend(_normalize_many(runtime.get("events") or []))
                    storage.extend([x for x in (runtime.get("storage") or []) if isinstance(x, dict)])
                    dom.extend([x for x in (runtime.get("dom") or []) if isinstance(x, dict)])
                elif item.get("events") and (item.get("version") or item.get("liveMode") or item.get("installed")):
                    events.extend(_normalize_many(item.get("events") or []))
                    storage.extend([x for x in (item.get("storage") or []) if isinstance(x, dict)])
                    dom.extend([x for x in (item.get("dom") or []) if isinstance(x, dict)])
                else:
                    event = normalize_runtime_event(item)
                    if event:
                        events.append(event)
    return RuntimeEventStream(events=_dedupe(events), storage_snapshots=storage[:1000], dom_snapshots=dom[:1000], source_files=list(dict.fromkeys(source_files))[:500])


def load_event_stream_from_files(paths: Iterable[Path]) -> RuntimeEventStream:
    raw: list[Any] = []
    used: list[str] = []
    for path in paths:
        if not path.exists() or not path.is_file():
            continue
        try:
            raw.append(json.loads(path.read_text(encoding="utf-8", errors="ignore")))
            used.append(str(path))
        except Exception:
            continue
    return build_event_stream(raw, source_files=used)


def _normalize_many(values: Iterable[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for value in values:
        event = normalize_runtime_event(value) if isinstance(value, dict) else None
        if event:
            out.append(event)
    return out


def _walk(value: Any):
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from _walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v)


def _dedupe(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for event in events:
        key = json.dumps({"type": event.get("type"), "url": event.get("url"), "data": event.get("data")}, sort_keys=True, default=str, ensure_ascii=False)[:2000]
        if key in seen:
            continue
        seen.add(key)
        out.append(event)
    return out[:10000]
