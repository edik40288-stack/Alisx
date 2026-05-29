from __future__ import annotations

from alisx.learning.experience_memory import ExperienceMemory, apply_experience_memory


def _probe(path="/api/wallet/wallet_123", **overrides):
    probe = {
        "id": "probe-1",
        "bug_type": "BOLA",
        "probe_type": "forced_owner",
        "baseline_request": {"method": "GET", "path": path, "actor": "attacker"},
        "mutation": {"replace": {"path.wallet_id": "victim.wallet_id"}},
        "confirmed_conditions": ["victim_owner_marker_visible"],
        "evidence_required": ["owner_marker_diff"],
        "risk": "read_only",
        "priority": 50,
        "priority_queue": "normal",
    }
    probe.update(overrides)
    return probe


def test_confirmed_pattern_saved(tmp_path):
    memory_path = tmp_path / "experience_memory.json"
    memory = ExperienceMemory.load(memory_path)

    exp = memory.record_confirmed(_probe(), evidence_refs=["ev_confirmed"], reasons=["owner_marker_diff"])
    memory.save()

    reloaded = ExperienceMemory.load(memory_path)
    assert reloaded.data["confirmed_patterns"][0]["fingerprint"] == exp.fingerprint
    assert reloaded.data["confirmed_patterns"][0]["evidence_refs"] == ["ev_confirmed"]


def test_false_positive_saved(tmp_path):
    memory = ExperienceMemory.load(tmp_path / "experience_memory.json")

    memory.record_false_positive(_probe("/profile/public/user_1"), reasons=["public_object"])

    assert memory.data["false_positive_patterns"]
    assert "public_object" in memory.data["false_positive_patterns"][0]["reasons"]


def test_next_run_uses_memory_to_prioritize_confirmed_pattern(tmp_path):
    path = tmp_path / "experience_memory.json"
    memory = ExperienceMemory.load(path)
    memory.record_confirmed(_probe(), evidence_refs=["ev1"])
    memory.save()

    fresh_probe = _probe("/api/wallet/wallet_999", id="fresh")
    other_probe = _probe("/assets/app.js", id="static", bug_type="misconfig", probe_type="static_diff", mutation={}, confirmed_conditions=[])

    ordered = apply_experience_memory([other_probe, fresh_probe], path=path)

    assert ordered[0]["id"] == "fresh"
    assert ordered[0]["priority"] > 50
    assert "previously_confirmed_pattern" in ordered[0]["experience_memory"]["reasons"]


def test_replay_failure_and_failed_probe_are_recorded(tmp_path):
    memory = ExperienceMemory.load(tmp_path / "experience_memory.json")

    memory.record_replay_failure(_probe(), "missing_csrf")
    memory.record_probe_outcome(_probe("/api/unknown"), "ERROR", reasons=["executor_error"])

    assert memory.data["replay_failures"]
    assert memory.data["failed_probes"]
