from __future__ import annotations

import json
from pathlib import Path

from alisx.benchmark.arena import BenchmarkArena


def test_benchmark_arena_writes_score_files(tmp_path: Path):
    seed = tmp_path / "seed.json"
    seed.write_text(json.dumps([{"id": "r1", "method": "GET", "url": "https://example.com/api/wallet/1", "role": "victim", "status": 200, "response_body": "wallet_1"}]), encoding="utf-8")
    fixtures = tmp_path / "fixtures.json"
    fixtures.write_text(json.dumps({"fixtures": [{"fixture_id": "fx", "name": "fx", "seed_data": str(seed), "expected": {}}]}), encoding="utf-8")

    result = BenchmarkArena(fixtures, tmp_path / "reports", tmp_path / "evidence").run()

    assert result.fixture_count == 1
    assert (tmp_path / "reports" / "benchmark_score.json").exists()
    assert (tmp_path / "reports" / "benchmark_score.md").exists()
    assert (tmp_path / "reports" / "benchmark_history.jsonl").exists()
