from __future__ import annotations

import json
import os
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

TRUE = {"1", "true", "yes", "on"}


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in TRUE


def env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except Exception:
        return default


def short_summary(value: Any, max_len: int = 220) -> str:
    try:
        if isinstance(value, dict):
            text = " ".join(f"{k}={v}" for k, v in sorted(value.items()) if k not in {"body", "response", "response_body"})
        elif isinstance(value, list):
            text = f"items={len(value)}"
        else:
            text = str(value)
    except Exception:
        text = repr(value)
    return text[:max_len]


class StageTrace:
    """Small operator-visible stage tracer.

    It does not change module behavior. It only prints concise progress and writes
    CURRENT_STAGE files so a long post-Ctrl+C run is never silent. The stage is
    intentionally non-invasive: no forced kill, no browser navigation, no refresh.
    """

    def __init__(self, name: str, reports_dir: str | Path = "data/reports", *, enabled: bool | None = None, heartbeat_sec: int | None = None):
        self.name = name
        self.reports_dir = Path(reports_dir)
        self.enabled = env_bool("ALISX_STAGE_TRACE", True) if enabled is None else enabled
        self.heartbeat_sec = heartbeat_sec if heartbeat_sec is not None else env_int("ALISX_STAGE_HEARTBEAT_SEC", 20)
        self.started = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _print(self, msg: str) -> None:
        if self.enabled:
            print(msg, flush=True)

    def _write_state(self, status: str, extra: dict[str, Any] | None = None) -> None:
        try:
            self.reports_dir.mkdir(parents=True, exist_ok=True)
            data = {
                "stage": self.name,
                "status": status,
                "started_at": self.started,
                "elapsed_sec": round(time.time() - self.started, 2) if self.started else 0,
            }
            if extra:
                data.update(extra)
            (self.reports_dir / "CURRENT_STAGE.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
            lines = [
                "# ALIS X — Current Stage",
                "",
                f"- stage: `{self.name}`",
                f"- status: **{status}**",
                f"- elapsed_sec: **{data['elapsed_sec']}**",
            ]
            if extra:
                lines += ["", "## Extra"]
                for k, v in extra.items():
                    lines.append(f"- `{k}`: `{v}`")
            (self.reports_dir / "CURRENT_STAGE.md").write_text("\n".join(lines), encoding="utf-8")
        except Exception:
            pass

    def __enter__(self) -> "StageTrace":
        self.started = time.time()
        self._print(f"[ALIS][stage:start] {self.name}")
        self._write_state("RUNNING")
        if self.enabled and self.heartbeat_sec > 0:
            def beat() -> None:
                while not self._stop.wait(self.heartbeat_sec):
                    elapsed = int(time.time() - self.started)
                    self._print(f"[ALIS][stage:still-running] {self.name} elapsed={elapsed}s")
                    self._write_state("RUNNING", {"heartbeat": True})
            self._thread = threading.Thread(target=beat, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self._stop.set()
        elapsed = round(time.time() - self.started, 2)
        if exc is None:
            self._print(f"[ALIS][stage:done] {self.name} elapsed={elapsed}s")
            self._write_state("DONE", {"elapsed_sec": elapsed})
        else:
            self._print(f"[ALIS][stage:error] {self.name} elapsed={elapsed}s error={type(exc).__name__}: {exc}")
            self._write_state("ERROR", {"elapsed_sec": elapsed, "error": f"{type(exc).__name__}: {exc}"})
        return False


@contextmanager
def trace_stage(name: str, reports_dir: str | Path = "data/reports") -> Iterator[StageTrace]:
    tr = StageTrace(name, reports_dir)
    with tr:
        yield tr
