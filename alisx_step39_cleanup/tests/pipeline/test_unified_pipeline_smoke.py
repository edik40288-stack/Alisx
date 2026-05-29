from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from alisx.core.decision_contract import FinalStatus
from alisx.pipeline.unified_pipeline import PIPELINE_STAGES, run_unified_pipeline


def test_unified_pipeline_dry_run_seed_data_produces_outputs(tmp_path):
    reports = tmp_path / "reports"
    evidence = tmp_path / "evidence"
    result = run_unified_pipeline(
        mode="full",
        input_dir=tmp_path / "empty_input",
        reports_dir=reports,
        evidence_dir=evidence,
        seed_data_dir=Path("seed_data"),
    )

    assert result.status in {"OK", "PARTIAL"}
    assert [stage.name for stage in result.stages] == PIPELINE_STAGES
    assert (reports / "UNIFIED_PIPELINE.json").exists()
    assert (reports / "UNIFIED_PIPELINE.md").exists()
    assert Path(result.decisions_path).exists()
    assert any((evidence / "public").glob("*.json"))

    summary = json.loads((reports / "UNIFIED_PIPELINE.json").read_text())
    decisions = json.loads(Path(result.decisions_path).read_text())
    assert summary["external_mini_verifier_required"] is False
    assert summary.get("quality_gate") is not None
    assert summary["decision_count"] >= 1
    assert decisions
    assert all(d["status"] in {s.value for s in FinalStatus} for d in decisions)
    assert not any(d["status"] == FinalStatus.CONFIRMED.value for d in decisions)


def test_unified_cli_runs_full_mode_on_seed_data(tmp_path):
    reports = tmp_path / "reports_cli"
    evidence = tmp_path / "evidence_cli"
    completed = subprocess.run(
        [
            sys.executable,
            "scripts/alisx.py",
            "unified",
            "--mode",
            "full",
            "--input",
            str(tmp_path / "empty_input"),
            "--reports",
            str(reports),
            "--evidence",
            str(evidence),
            "--seed-data",
            "seed_data",
        ],
        cwd=Path.cwd(),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    assert "ALIS X unified pipeline finished" in completed.stdout
    assert (reports / "UNIFIED_PIPELINE.json").exists()
    assert (reports / "DECISIONS.json").exists()
    assert any((evidence / "public").glob("*.json"))
