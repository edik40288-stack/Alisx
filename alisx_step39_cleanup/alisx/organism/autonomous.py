from __future__ import annotations

from pathlib import Path

from alisx.pipeline.unified_pipeline import run_unified_pipeline
from alisx.organism.stage_contracts import PipelineRunResult


def run_autonomous_organism(
    *,
    mode: str = "full",
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    evidence_dir: str | Path = "data/evidence",
    seed_data_dir: str | Path = "seed_data",
    target_url: str | None = None,
) -> PipelineRunResult:
    """Canonical organism entrypoint: use Unified Pipeline, not mini-verifiers."""
    return run_unified_pipeline(
        mode=mode,
        input_dir=input_dir,
        reports_dir=reports_dir,
        evidence_dir=evidence_dir,
        seed_data_dir=seed_data_dir,
        target_url=target_url,
    )
