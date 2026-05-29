from __future__ import annotations

from alisx.learning.false_positive_memory import FalsePositiveMemory, apply_false_positive_memory
from alisx.planner.prioritizer import PriorityBrain


def _probe(**overrides):
    base = {
        "probe_type": "forced_owner",
        "bug_type": "BOLA",
        "method": "GET",
        "baseline_request": {"method": "GET", "path": "/api/profile/user_123", "url": "https://app.test/api/profile/user_123"},
        "mutation": {"replace": {"path.user_id": "victim.user_id"}},
        "confirmed_conditions": ["owner_marker_visible"],
        "risk": "read_only",
        "priority": 80,
    }
    base.update(overrides)
    return base


def test_endpoint_public_false_positive_is_saved_and_reused(tmp_path):
    path = tmp_path / "fp.json"
    memory = FalsePositiveMemory.load(path)
    candidate = _probe(metadata={"public": True})

    saved = memory.record_endpoint_public(candidate, reasons=["endpoint public"])
    memory.save()

    reloaded = FalsePositiveMemory.load(path)
    advice = reloaded.advise(candidate)
    assert saved.pattern_type == "endpoint_public"
    assert advice.suppress is True
    assert "known_endpoint_public" in advice.reasons
    assert advice.queue_hint == "suppressed"


def test_diff_meaningless_false_positive_suppresses_repeat(tmp_path):
    path = tmp_path / "fp.json"
    memory = FalsePositiveMemory.load(path)
    candidate = _probe(only_nonce_diff=True, metadata={"only_nonce_diff": True})

    memory.record_diff_meaningless(candidate, reasons=["nonce-only DOM diff"])
    memory.save()

    repeated = FalsePositiveMemory.load(path).suppress_known_false_positives([candidate])[0]
    assert repeated["known_false_positive"] is True
    assert repeated["priority_queue"] == "suppressed"
    assert repeated["priority"] < candidate["priority"]


def test_response_shared_and_field_not_sensitive_patterns_are_stored(tmp_path):
    memory = FalsePositiveMemory.load(tmp_path / "fp.json")
    shared = _probe(baseline_request={"method": "GET", "path": "/api/catalog/1"}, metadata={"shared_response": True})
    field = _probe(baseline_request={"method": "GET", "path": "/api/profile/1"}, field="displayName")

    memory.record_response_shared(shared)
    memory.record_field_not_sensitive(field, field="displayName")

    assert memory.advise(shared).suppress is True
    assert memory.advise(field).suppress is True


def test_cors_public_only_false_positive_is_suppressed(tmp_path):
    memory = FalsePositiveMemory.load(tmp_path / "fp.json")
    cors = {
        "probe_type": "cors",
        "bug_type": "CORS",
        "method": "GET",
        "endpoint": "/api/public/config",
        "metadata": {"cors": True, "public": True},
        "priority": 50,
    }

    memory.record_cors_public_only(cors)
    advice = memory.advise(cors)
    assert advice.suppress is True
    assert "known_cors_public_only" in advice.reasons


def test_priority_brain_uses_false_positive_memory_to_avoid_repeat(tmp_path):
    memory = FalsePositiveMemory.load(tmp_path / "fp.json")
    noisy = _probe(metadata={"public": True})
    valuable = _probe(baseline_request={"method": "GET", "path": "/api/wallet/wallet_123"}, metadata={"owner": "victim"})
    memory.record_endpoint_public(noisy)

    ordered = PriorityBrain(false_positive_memory=memory, use_experience_memory=False, use_strategy_memory=False).prioritize([noisy, valuable])

    suppressed = next(item for item in ordered if item.get("known_false_positive"))
    assert suppressed["priority_queue"] == "suppressed"
    assert ordered[0]["baseline_request"]["path"] == "/api/wallet/wallet_123"


def test_apply_false_positive_memory_helper(tmp_path):
    path = tmp_path / "fp.json"
    memory = FalsePositiveMemory.load(path)
    candidate = _probe(metadata={"public": True})
    memory.record_endpoint_public(candidate)
    memory.save()

    enriched = apply_false_positive_memory([candidate], path=path)[0]
    assert enriched["known_false_positive"] is True
