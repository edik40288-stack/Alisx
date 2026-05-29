from __future__ import annotations

"""Compatibility facade for old final-verifier callers.

Final vulnerability decisions are owned only by alisx.decisions.decision_engine.
This adapter preserves the historical report shape but never promotes a row to
a final CONFIRMED/accepted bug by itself.
"""

import json
import time
from pathlib import Path
from typing import Any


def verify_final_candidates(candidates: Any, *, current_target: str = "", live_mode: bool = True, reports_dir: str | Path | None = None) -> dict[str, Any]:
    rows = candidates.get("rows") if isinstance(candidates, dict) else candidates
    rows = [r for r in (rows or []) if isinstance(r, dict)]
    reviewed = []
    for r in rows:
        reviewed.append({
            **r,
            "verifier_status": "adapter_review_only",
            "final": False,
            "canonical_authority": "alisx.decisions.decision_engine.DecisionEngine",
            "reason": "legacy_final_verifier_no_longer_accepts_candidates",
        })
    result = {
        "generated_at": time.time(),
        "checked": len(rows),
        "accepted": 0,
        "rejected": 0,
        "adapter_only": True,
        "canonical_authority": "alisx.decisions.decision_engine.DecisionEngine",
        "rows": reviewed,
        "rejected_rows": [],
    }
    if reports_dir:
        p = Path(reports_dir)
        p.mkdir(parents=True, exist_ok=True)
        (p / "FINAL_VERIFIER.json").write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return result
