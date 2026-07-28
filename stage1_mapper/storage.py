from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from .models import SessionState


class SessionStore(Protocol):
    def put(self, key: str, state: SessionState) -> None: ...
    def get(self, key: str) -> SessionState | None: ...


@dataclass(slots=True)
class MemorySessionStore:
    data: dict[str, str] = field(default_factory=dict)

    def put(self, key: str, state: SessionState) -> None:
        self.data[key] = state.to_json(redact=False)

    def get(self, key: str) -> SessionState | None:
        raw = self.data.get(key)
        return SessionState.from_json(raw) if raw else None


class RedisSessionStore:
    def __init__(self, redis_url: str, prefix: str = "alisx:stage1:session") -> None:
        try:
            import redis  # type: ignore
        except Exception as exc:  # pragma: no cover - optional dependency
            raise RuntimeError("Install redis extra: pip install .[redis]") from exc
        self.client = redis.from_url(redis_url)
        self.prefix = prefix

    def _key(self, key: str) -> str:
        return f"{self.prefix}:{key}"

    def put(self, key: str, state: SessionState) -> None:
        self.client.set(self._key(key), state.to_json(redact=False))

    def get(self, key: str) -> SessionState | None:
        raw = self.client.get(self._key(key))
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return SessionState.from_json(raw)


def make_store(redis_url: str | None) -> SessionStore:
    if redis_url:
        return RedisSessionStore(redis_url)
    return MemorySessionStore()
