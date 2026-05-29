from __future__ import annotations

"""Quarantine stale reports from previous captures.

ALIS is memory-heavy. A bad run can poison the next one if old reports remain in
`data/reports` while new `data/input` has a different capture. This guard moves
reports older than `_capture_summary.json` into `_stale_previous_run/` so current
reasoning only sees artifacts generated after the current capture finalized.
"""

import json
import shutil
import time
from dataclasses import asdict, dataclass
from pathlib import Path

CURRENT_SAFE = {"RELEASE_GATE.json", "RELEASE_GATE.md", "PIPELINE_AUDIT.json", "PIPELINE_AUDIT.md", "PAIRED_CAPTURE_GUARD.json", "PAIRED_CAPTURE_GUARD.md"}

@dataclass
class ReportFreshnessGuardResult:
    generated_at: float
    verdict: str
    capture_summary_mtime: float | None
    quarantined_count: int
    kept_count: int
    quarantined: list[str]
    warnings: list[str]


def run_report_freshness_guard(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports") -> ReportFreshnessGuardResult:
    input_dir = Path(input_dir); reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    summary = input_dir / "_capture_summary.json"
    warnings: list[str] = []
    if not summary.exists():
        res = ReportFreshnessGuardResult(time.time(), "NO_CAPTURE_SUMMARY", None, 0, 0, [], ["no _capture_summary.json; not quarantining reports"])
    else:
        cutoff = summary.stat().st_mtime
        stale_dir = reports_dir / "_stale_previous_run"
        stale_dir.mkdir(exist_ok=True)
        quarantined: list[str] = []
        kept = 0
        for path in list(reports_dir.iterdir()):
            if path.name.startswith("_") or path.name in CURRENT_SAFE or not path.is_file():
                kept += 1
                continue
            try:
                if path.stat().st_mtime < cutoff:
                    dest = stale_dir / path.name
                    if dest.exists():
                        dest = stale_dir / f"{int(time.time())}_{path.name}"
                    shutil.move(str(path), str(dest))
                    quarantined.append(path.name)
                else:
                    kept += 1
            except Exception as exc:
                warnings.append(f"could_not_check:{path.name}:{type(exc).__name__}")
        verdict = "STALE_REPORTS_QUARANTINED" if quarantined else "CURRENT_REPORTS_ONLY"
        res = ReportFreshnessGuardResult(time.time(), verdict, cutoff, len(quarantined), kept, quarantined, warnings)
    payload = asdict(res)
    (reports_dir / "REPORT_FRESHNESS_GUARD.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = ["# ALIS X — Report Freshness Guard", "", f"- verdict: **{res.verdict}**", f"- quarantined: **{res.quarantined_count}**", f"- kept: **{res.kept_count}**", "", "## Quarantined"]
    lines += [f"- `{x}`" for x in res.quarantined[:80]] or ["- none"]
    if res.warnings:
        lines += ["", "## Warnings"] + [f"- {w}" for w in res.warnings]
    (reports_dir / "REPORT_FRESHNESS_GUARD.md").write_text("\n".join(lines), encoding="utf-8")
    return res
