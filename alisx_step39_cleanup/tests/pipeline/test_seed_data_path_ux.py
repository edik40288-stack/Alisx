from __future__ import annotations

import json
from pathlib import Path

from alisx.pipeline.unified_pipeline import UnifiedPipeline, run_unified_pipeline


def test_seed_data_file_loads_requests(tmp_path):
    seed_file = tmp_path / "requests.json"
    seed_file.write_text(json.dumps([{"id": "r1", "method": "GET", "url": "https://example.com/api/profile/1"}]), encoding="utf-8")

    result = run_unified_pipeline(
        mode="dry-run",
        input_dir=tmp_path / "empty_input",
        reports_dir=tmp_path / "reports",
        evidence_dir=tmp_path / "evidence",
        seed_data_dir=seed_file,
    )

    assert result.metrics["captured_requests_count"] == 1
    assert result.metrics["input_source"] == "seed_data_file"


def test_seed_data_directory_still_loads_requests(tmp_path):
    seed_dir = tmp_path / "seed_data"
    seed_dir.mkdir()
    (seed_dir / "requests.json").write_text(json.dumps({"requests": [{"id": "r1", "method": "GET", "url": "https://example.com/api/profile/1"}]}), encoding="utf-8")

    result = run_unified_pipeline(
        mode="dry-run",
        input_dir=tmp_path / "empty_input",
        reports_dir=tmp_path / "reports",
        evidence_dir=tmp_path / "evidence",
        seed_data_dir=seed_dir,
    )

    assert result.metrics["captured_requests_count"] == 1
    assert result.metrics["input_source"] == "seed_data_dir"


def test_non_json_seed_file_does_not_silently_become_directory(tmp_path):
    seed_file = tmp_path / "requests.txt"
    seed_file.write_text("[]", encoding="utf-8")

    assert UnifiedPipeline._load_requests_from_path(seed_file) == []
