from alisx.core.impact_readback import assess_readback, complete_impact_readback


def _execution(status_code: int, body: str = "before", *, live: bool = True):
    return {
        "executed_check": live,
        "live_executed": live,
        "output": {
            "adapter_result": {
                "response_metadata": {"status_code": status_code},
                "body_sample": body,
            }
        },
    }


def _readback_result(status_code: int = 200, body: str = "after", *, live: bool = True):
    return {
        "executed_check": live,
        "live_executed": live,
        "output": {
            "adapter_result": {
                "response_metadata": {"status_code": status_code},
                "body_sample": body,
            }
        },
    }


class _MustNotExecute:
    called = False

    def execute(self, *args, **kwargs):  # pragma: no cover - should stay blocked before probe execution
        self.called = True
        raise AssertionError("readback executor must not run after failed mutation")


def test_422_cannot_be_readback_verified():
    env = {"method": "POST", "url": "http://lab.local/api/exports", "role": "attacker"}
    result = assess_readback(env, _execution(422), [_readback_result(200, "changed")], [{"method": "GET"}])

    assert result["readback_verified"] is False
    assert result["reason"] == "mutation_failed_readback_not_eligible"
    assert result["initial_status_code"] == 422


def test_401_cannot_be_readback_verified():
    env = {"method": "POST", "url": "http://lab.local/api/invoices", "role": "attacker"}
    result = assess_readback(env, _execution(401), [_readback_result(200, "changed")], [{"method": "GET"}])

    assert result["readback_verified"] is False
    assert result["reason"] == "mutation_failed_readback_not_eligible"
    assert result["initial_status_code"] == 401


def test_readback_requires_successful_mutation():
    env = {"method": "POST", "url": "http://lab.local/api/exports/1/finalize", "role": "attacker"}
    executor = _MustNotExecute()

    result = complete_impact_readback(env, _execution(422), executor)

    assert result["readback_attempted"] is False
    assert result["readback_verified"] is False
    assert result["reason"] == "mutation_failed_readback_not_eligible"
    assert executor.called is False


def test_readback_requires_state_delta():
    env = {"method": "POST", "url": "http://lab.local/api/invoices/1/transition", "role": "attacker"}
    execution = _execution(200, "same-state")
    result = assess_readback(env, execution, [_readback_result(200, "same-state")], [{"method": "GET"}])

    assert result["readback_verified"] is False
    assert result["state_changed"] is False
    assert result["reason"] == "readback_executed_no_state_delta"
