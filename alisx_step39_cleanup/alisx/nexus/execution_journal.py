from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_execution_journal(reports_dir: str | Path = "data/reports") -> list[dict[str, Any]]:
    p = Path(reports_dir) / "EXECUTION_JOURNAL.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def summarize_execution_journal(reports_dir: str | Path = "data/reports") -> dict[str, Any]:
    rows = load_execution_journal(reports_dir)
    events = {}
    for row in rows:
        for ev in row.get("journal") or []:
            name = str(ev.get("event") or "unknown")
            events[name] = events.get(name, 0) + 1
    return {"tasks": len(rows), "events": events}
