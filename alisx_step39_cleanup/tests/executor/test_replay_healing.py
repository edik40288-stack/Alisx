from alisx.executor.replay_healing import ReplayHealingEngine, ReplayHealingStatus, heal_replay


def test_missing_csrf_repaired_and_logged():
    result = ReplayHealingEngine().heal(
        {"method": "POST", "url": "https://app.test/api/profile", "json": {"name": "a"}},
        "CSRF token missing",
        context={"csrf_token": "csrf_123"},
    )
    assert result.status == ReplayHealingStatus.SUCCESS
    assert result.repaired is True
    assert result.snapshot.csrf == "csrf_123"
    assert result.snapshot.headers["x-csrf-token"] == "csrf_123"
    assert {tuple(item.to_dict().items())[0] for item in result.attempts if item.to_dict()}
    assert {entry.get("fix") for entry in result.to_dict()["attempts"]} >= {"refresh_csrf_header"}


def test_apollo_header_repaired():
    result = heal_replay(
        {
            "method": "POST",
            "url": "https://app.test/graphql",
            "json": {"query": "query Viewer { viewer { id } }", "variables": {}},
            "headers": {"content-type": "application/json"},
        },
        "missing apollo header",
    )
    assert result.status == ReplayHealingStatus.SUCCESS
    assert result.snapshot.headers["apollo-require-preflight"] == "true"
    assert {entry.get("fix") for entry in result.to_dict()["attempts"]} >= {"add_apollo_require_preflight"}


def test_wrong_content_type_repaired_for_graphql():
    result = ReplayHealingEngine().heal(
        {
            "method": "POST",
            "url": "https://app.test/graphql",
            "json": {"query": "query Viewer { viewer { id } }", "variables": {}},
            "headers": {"content-type": "text/plain"},
        },
        "unsupported media type wrong content-type",
    )
    assert result.status == ReplayHealingStatus.SUCCESS
    assert result.snapshot.content_type == "application/json"
    assert result.snapshot.headers["content-type"] == "application/json"


def test_expired_session_marked_not_repaired():
    result = ReplayHealingEngine().heal(
        {"method": "GET", "url": "https://app.test/api/profile", "cookies_ref": "old_session"},
        "session expired login required",
    )
    assert result.status == ReplayHealingStatus.NOT_REPAIRED
    assert result.repaired is False
    assert result.unrepaired_reason == "expired_session_requires_fresh_actor_session"
    assert result.to_dict()["attempts"][-1]["result"] == "not_repaired"
