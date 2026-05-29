from __future__ import annotations

from pathlib import Path
from typing import Any

from .dashboard_data import build_dashboard
from .report_generator import write_dashboard


def run_evaluation_dashboard(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    top: int = 200,
) -> dict[str, Any]:
    """Canonical truth dashboard for ALISX effectiveness.

    This layer is read-only. It measures coverage, confirmed/rejected findings,
    false-positive pressure, workflow/role/object coverage, mutation success,
    replay stability and proof completeness. It does not replace proof_v3,
    memory_v3 or final operator reports; it measures whether they are working.
    """
    dashboard = build_dashboard(input_dir=input_dir, reports_dir=reports_dir, top=top)
    write_dashboard(dashboard, reports_dir=reports_dir)
    return dashboard.to_dict()
