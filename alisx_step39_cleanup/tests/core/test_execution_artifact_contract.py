from alisx.core.execution_artifacts import classify_executable, is_reasoning_artifact_url
from alisx.nexus.hypothesis_pool import run_hypothesis_pool
from pathlib import Path
import json


def test_reasoning_artifacts_are_not_executable_requests():
    for target in [
        "report://direction_02",
        "state://pre_kyc->kyc_pending",
        "graphql.operation",
        "wallet.withdraw",
        "invoice_paid",
    ]:
        assert is_reasoning_artifact_url(target)
        c = classify_executable({"target_url": target, "method": "GET"})
        assert not c.executable
        assert c.reasoning_artifact or c.reason == "scheme_missing_or_non_executable"


def test_hypothesis_pool_filters_reasoning_artifacts_from_active_tasks(tmp_path: Path):
    reports = tmp_path / "reports"
    proofs = tmp_path / "proofs"
    reports.mkdir(); proofs.mkdir()
    (reports / "TOP3_DIRECTION_ENGINE.json").write_text(json.dumps({
        "directions": [
            {"target_url": "report://direction_02", "method": "GET", "family": "withdraw", "priority": 100},
            {"target_url": "http://127.0.0.1:8000/api/client-manifest", "method": "GET", "family": "api", "priority": 90},
            {"target_url": "http://127.0.0.1:8000/api/payouts", "method": "POST", "family": "withdraw", "priority": 95},
        ]
    }), encoding="utf-8")
    result = run_hypothesis_pool(reports_dir=reports, proofs_dir=proofs, top=10)
    tasks = result["executable_tasks"]
    urls = [t["target_url"] for t in tasks]
    assert "report://direction_02" not in urls
    assert "http://127.0.0.1:8000/api/payouts" not in urls  # no body, not executable
    assert "http://127.0.0.1:8000/api/client-manifest" in urls
