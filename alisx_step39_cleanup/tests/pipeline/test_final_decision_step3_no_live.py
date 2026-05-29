import json

from alisx.pipeline import unified_pipeline as up
from alisx.verification.door_model import DoorCampaignPolicy


def test_final_decision_only_step3_skips_live_reverification_and_door_campaign(tmp_path, monkeypatch):
    input_dir = tmp_path / "input"
    reports_dir = tmp_path / "reports"
    evidence_dir = tmp_path / "evidence"
    input_dir.mkdir()
    (input_dir / "requests.json").write_text(json.dumps([
        {
            "id": "r1",
            "url": "http://127.0.0.1:65530/api/private/1",
            "method": "GET",
            "headers": {"Cookie": "lab=attacker"},
            "role": "attacker",
            "status": 200,
            "response_body": "{\"secret\":\"victim private secret\",\"flag\":\"FLAG{x}\"}",
        }
    ]), encoding="utf-8")
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_ENABLE_LIVE_EXECUTION", "true")
    monkeypatch.setenv("ALISX_ALLOW_HTTP_LIVE", "true")

    def explode_executor(*args, **kwargs):  # pragma: no cover - must not be called
        raise AssertionError("FINAL_DECISION_ONLY must not instantiate live UnifiedExecutor")

    monkeypatch.setattr(up, "UnifiedExecutor", explode_executor)
    result = up.run_unified_pipeline(
        mode="FINAL_DECISION_ONLY",
        input_dir=input_dir,
        reports_dir=reports_dir,
        evidence_dir=evidence_dir,
        target_url="http://127.0.0.1:65530",
    )

    assert result.metrics["decision_only_mode"] is True
    assert result.metrics["live_verification_skipped"] is True
    assert result.metrics["unified_baseline_executed"] == 0
    assert result.metrics["attempt_count"] == 0


def test_explicit_door_campaign_false_overrides_lab_max_power(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.setenv("ALISX_DOOR_CAMPAIGN_ENABLED", "false")
    assert DoorCampaignPolicy.from_env().enabled is False
