from __future__ import annotations
import json, time
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any

VALID = {"success", "fail", "pending"}

@dataclass
class ReplayMemoryRecord:
    replay_id: str
    status: str = "pending"
    reason: str = "not_executed"
    retry_count: int = 0
    linked_execution_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    updated_at: float = field(default_factory=time.time)
    def __post_init__(self):
        if self.status not in VALID: self.status = "pending"
        if not self.reason: self.reason = "reason_required"
    def to_dict(self): return asdict(self)

class ReplayMemory:
    def __init__(self, path: str | Path = "REPLAY_MEMORY.json") -> None:
        self.path = Path(path); self.records: dict[str, ReplayMemoryRecord] = {}
        if self.path.exists():
            try:
                for k, v in json.loads(self.path.read_text()).get("records", {}).items(): self.records[k] = ReplayMemoryRecord(**v)
            except Exception: pass
    def upsert(self, replay_id: str, *, status: str, reason: str, linked_execution_id: str = "", retry_count: int | None = None, **metadata: Any) -> ReplayMemoryRecord:
        old = self.records.get(replay_id)
        rec = ReplayMemoryRecord(replay_id=replay_id, status=status, reason=reason, retry_count=(old.retry_count if retry_count is None and old else (retry_count or 0)), linked_execution_id=linked_execution_id or (old.linked_execution_id if old else ""), metadata={**(old.metadata if old else {}), **metadata})
        self.records[replay_id] = rec; self.write(); return rec
    def consistency(self) -> float:
        if not self.records: return 1.0
        ok = sum(1 for r in self.records.values() if r.status in VALID and r.reason and (r.status == "pending" or r.linked_execution_id))
        return round(ok / len(self.records), 4)
    def to_dict(self): return {"records": {k: v.to_dict() for k, v in self.records.items()}, "metrics": {"replay_memory_consistency": self.consistency()}}
    def write(self): self.path.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
