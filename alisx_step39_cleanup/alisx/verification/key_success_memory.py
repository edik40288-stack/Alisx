from __future__ import annotations

"""Lightweight learning memory for Door -> Keyring campaigns.

This is intentionally local/runtime-only. It does not create a new reasoning
subsystem; it only remembers which key names produced useful campaign signals
for a door family/state and lets the next similar door try them first.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import json
import os
import tempfile
import time

from alisx.core.env_policy import env_bool, env_str


DEFAULT_MEMORY_PATH = "data/runtime/campaign_success_keys.json"


def _enabled() -> bool:
    return env_bool("CAMPAIGN_KEY_MEMORY_ENABLED", True)


def _path() -> Path:
    return Path(env_str("CAMPAIGN_KEY_MEMORY_PATH", DEFAULT_MEMORY_PATH))


def _bucket(family: str, state: str = "") -> str:
    family = (family or "generic_business_state").strip() or "generic_business_state"
    state = (state or "ANY").strip().upper() or "ANY"
    return f"{family}::{state}"


@dataclass
class KeySuccessMemory:
    path: Path = field(default_factory=_path)

    def load(self) -> dict[str, Any]:
        if not _enabled():
            return {}
        try:
            if not self.path.exists():
                return {}
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def top_keys(self, family: str, state: str = "", *, limit: int = 5) -> list[str]:
        data = self.load()
        names: dict[str, float] = {}
        for bucket in (_bucket(family, state), _bucket(family, "ANY")):
            for key, rec in dict(data.get(bucket) or {}).items():
                try:
                    score = float(rec.get("score", 0))
                except Exception:
                    score = 0.0
                names[str(key)] = max(names.get(str(key), 0.0), score)
        return [name for name, _ in sorted(names.items(), key=lambda item: (-item[1], item[0]))[:limit]]

    def record(self, *, family: str, state: str = "", key_name: str, signal: str, status_code: int | None = None, door_id: str = "") -> None:
        if not _enabled() or not key_name:
            return
        data = self.load()
        now = int(time.time())
        for bucket_name in (_bucket(family, state), _bucket(family, "ANY")):
            bucket = dict(data.get(bucket_name) or {})
            rec = dict(bucket.get(key_name) or {})
            rec["key"] = key_name
            rec["family"] = family
            rec["state"] = state or "ANY"
            rec["hits"] = int(rec.get("hits") or 0) + 1
            rec["score"] = float(rec.get("score") or 0.0) + self._signal_weight(signal, status_code)
            rec["last_signal"] = signal
            rec["last_status_code"] = status_code
            rec["last_door_id"] = door_id
            rec["updated_at"] = now
            bucket[key_name] = rec
            data[bucket_name] = bucket
        self._atomic_write(data)

    def _signal_weight(self, signal: str, status_code: int | None) -> float:
        if signal == "strong":
            return 5.0
        if signal == "weak":
            return 2.0
        if isinstance(status_code, int) and status_code < 400:
            return 1.0
        return 0.25

    def _atomic_write(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=self.path.name, suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
            os.replace(tmp, self.path)
        finally:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except Exception:
                pass
