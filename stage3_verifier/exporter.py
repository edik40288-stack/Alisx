from __future__ import annotations

from pathlib import Path
from typing import Any
import json

from .models import ConfirmedBug, FalsePositive, UncertainFinding
from .artifact import atomic_write_text


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(obj, ensure_ascii=False, indent=2))


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else ""))


def write_confirmed_bugs(bugs: list[ConfirmedBug], output_dir: str | Path) -> None:
    _write_json(Path(output_dir) / "confirmed_bugs.json", [b.to_dict() for b in bugs])


def write_false_positives(fps: list[FalsePositive], output_dir: str | Path) -> None:
    _write_json(Path(output_dir) / "false_positives.json", [fp.to_dict() for fp in fps])


def write_uncertain(uncertain: list[UncertainFinding], output_dir: str | Path) -> None:
    _write_json(Path(output_dir) / "uncertain.json", [u.to_dict() for u in uncertain])


def write_verification_logs(logs: list[dict[str, Any]], output_dir: str | Path) -> None:
    _write_jsonl(Path(output_dir) / "verification_logs.jsonl", logs)


def write_poc_library(bugs: list[ConfirmedBug], output_dir: str | Path) -> None:
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    lib = ["#!/usr/bin/env bash", "set -euo pipefail", ""]
    indiv = root / "poc_individual"
    indiv.mkdir(parents=True, exist_ok=True)
    for i, bug in enumerate(bugs, 1):
        bug_id = f"BUG-{i:03d}"
        curl = bug.poc.get("curl", "")
        py = bug.poc.get("python", "")
        har = bug.poc.get("har", "")
        lib.append(f"# {bug_id}: {bug.title}")
        lib.append(curl)
        lib.append("")
        atomic_write_text(indiv / f"{bug_id}_curl.sh", curl)
        atomic_write_text(indiv / f"{bug_id}_poc.py", py)
        atomic_write_text(indiv / f"{bug_id}.har", har)
    atomic_write_text(root / "poc_library.sh", "\n".join(lib))
