from __future__ import annotations

"""Audit that every supported bug class reaches the execution lifecycle.

This module is not a scanner.  It is a truth table that answers the operator's
question: did the generated class playbooks actually enter materialization,
execution, readback and decision stages?
"""

import json
import time
from pathlib import Path
from typing import Any

from alisx.nexus.bug_class_playbooks import TEN_BUG_CLASSES


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def _rows(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        raw = data.get("rows") or data.get("tasks") or data.get("items") or []
    else:
        raw = data
    return [x for x in raw if isinstance(x, dict)] if isinstance(raw, list) else []


def _task_bug_class(row: dict[str, Any]) -> str:
    for obj in (row, row.get("hypothesis") or {}, row.get("envelope") or {}, row.get("trace") or {}):
        if isinstance(obj, dict) and obj.get("bug_class"):
            return str(obj.get("bug_class"))
    return ""


def _executed(row: dict[str, Any]) -> bool:
    exe = row.get("execution") if isinstance(row.get("execution"), dict) else {}
    return bool(exe.get("executed_check") or exe.get("executed") or exe.get("status") == "EXECUTED")


def _readback(row: dict[str, Any]) -> bool:
    exe = row.get("execution") if isinstance(row.get("execution"), dict) else {}
    trace = row.get("trace") if isinstance(row.get("trace"), dict) else {}
    return bool(exe.get("readback_verified") or exe.get("state_changed") or trace.get("readback_status") == "READBACK_VERIFIED")


def _decision(row: dict[str, Any]) -> str:
    dec = row.get("decision") if isinstance(row.get("decision"), dict) else {}
    return str(dec.get("status") or dec.get("verdict") or "")


def run_bug_class_execution_assurance(reports_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs") -> dict[str, Any]:
    reports = Path(reports_dir); proofs = Path(proofs_dir)
    reports.mkdir(parents=True, exist_ok=True); proofs.mkdir(parents=True, exist_ok=True)
    playbook = _read_json(reports / "BUG_CLASS_EXECUTION_TASKS.json", {})
    planned = _rows(playbook)
    lifecycle = _read_json(reports / "EXECUTABLE_TASK_LIFECYCLE.json", {})
    lifecycle_rows = _rows(lifecycle)

    by_class: dict[str, dict[str, Any]] = {}
    for cls in TEN_BUG_CLASSES:
        plan_rows = [r for r in planned if str(r.get("bug_class") or "") == cls]
        life_rows = [r for r in lifecycle_rows if _task_bug_class(r) == cls]
        materialized = [r for r in life_rows if str(r.get("state") or "") in {"MATERIALIZED", "EXECUTED", "PROOF_ROUTED", "DECIDED"}]
        executed = [r for r in life_rows if _executed(r)]
        readback = [r for r in life_rows if _readback(r)]
        confirmed = [r for r in life_rows if _decision(r) in {"CONFIRMED", "CONFIRMED_HIGH_CONFIDENCE"}]
        blocked = [r for r in life_rows if r.get("blockers")]
        by_class[cls] = {
            "planned_steps": len(plan_rows),
            "lifecycle_rows": len(life_rows),
            "materialized": len(materialized),
            "executed": len(executed),
            "readback_verified": len(readback),
            "confirmed": len(confirmed),
            "blocked": len(blocked),
            "missing_from_lifecycle": max(0, len(plan_rows) - len(life_rows)),
            "status": "EXECUTED" if executed else ("MATERIALIZED_ONLY" if materialized else ("PLANNED_ONLY" if plan_rows else "MISSING")),
            "blocker_samples": [b for row in blocked[:5] for b in (row.get("blockers") or [])][:10],
        }

    missing = [cls for cls, row in by_class.items() if row["planned_steps"] == 0]
    not_entered = [cls for cls, row in by_class.items() if row["planned_steps"] and row["lifecycle_rows"] == 0]
    not_executed = [cls for cls, row in by_class.items() if row["planned_steps"] and row["executed"] == 0]
    result = {
        "generated_at": time.time(),
        "source": "alisx.nexus.bug_class_execution_assurance",
        "class_count": len(TEN_BUG_CLASSES),
        "classes": by_class,
        "missing_playbooks": missing,
        "not_entered_lifecycle": not_entered,
        "not_executed": not_executed,
        "all_classes_planned": not missing,
        "all_classes_entered_lifecycle": not not_entered,
        "all_classes_executed": not not_executed,
        "status": "ALL_CLASSES_EXECUTED" if not not_executed else "NOT_ALL_CLASSES_EXECUTED",
    }
    _write_json(reports / "BUG_CLASS_EXECUTION_ASSURANCE.json", result)
    lines = [
        "# ALIS X — Bug Class Execution Assurance",
        "",
        "Truth table for whether each supported bug class actually reached the executable lifecycle.",
        "",
        f"- status: **{result['status']}**",
        f"- all_classes_planned: `{result['all_classes_planned']}`",
        f"- all_classes_entered_lifecycle: `{result['all_classes_entered_lifecycle']}`",
        f"- all_classes_executed: `{result['all_classes_executed']}`",
        "",
        "## Classes",
    ]
    for cls in TEN_BUG_CLASSES:
        row = by_class[cls]
        lines.append(f"- `{cls}` status=`{row['status']}` planned={row['planned_steps']} lifecycle={row['lifecycle_rows']} materialized={row['materialized']} executed={row['executed']} readback={row['readback_verified']} confirmed={row['confirmed']} blocked={row['blocked']}")
        if row.get("blocker_samples"):
            lines.append(f"  - blockers: {row['blocker_samples']}")
    text = "\n".join(lines) + "\n"
    (reports / "BUG_CLASS_EXECUTION_ASSURANCE.md").write_text(text, encoding="utf-8")
    (proofs / "BUG_CLASS_EXECUTION_ASSURANCE.md").write_text(text, encoding="utf-8")
    return result
