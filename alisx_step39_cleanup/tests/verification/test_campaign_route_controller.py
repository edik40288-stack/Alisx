from alisx.verification.door_model import Door, DoorBudget
from alisx.verification.keyring import Key
from alisx.verification.mutation_campaign import CampaignRouteController, MutationCampaignRunner


def _door():
    return Door(
        door_id="door-test",
        family="workflow_bypass",
        state="UNVERIFIED_ACCOUNT",
        request={"method": "POST", "url": "http://shop.local/api/checkout/100", "json": {"discount": 100}},
        budget=DoorBudget(min_mutations_per_door=2, max_mutations_per_door=10, max_total_attempts=10, no_progress_attempt_limit=2, max_semantic_repeats=1),
    )


def _key(name="workflow_direct_final_endpoint", url="http://shop.local/api/checkout/100", mutation="workflow"):
    return Key(key_id=f"k:{name}", family="workflow_bypass", name=name, request={"method": "POST", "url": url, "json": {"discount": 100}, "role": "attacker"}, mutation_type=mutation)


def test_semantic_dedup_collapses_equivalent_cachebuster_urls():
    route = CampaignRouteController(_door(), DoorBudget(max_semantic_repeats=1))
    first = _key(url="http://shop.local/api/checkout/100?_=1")
    second = _key(url="http://shop.local/api/checkout/100?_=2")

    assert route.should_skip_key(first) == (False, "")
    skip, reason = route.should_skip_key(second)
    assert skip is True
    assert reason == "semantic_duplicate_budget_exhausted"


def test_progress_signals_reset_no_progress_streak():
    route = CampaignRouteController(_door(), DoorBudget(no_progress_attempt_limit=1))
    key = _key()
    boring = {"executed_check": True, "output": {"adapter_result": {"status_code": 404, "body": "not found"}}}
    progressed, _ = route.observe(key, boring)
    assert progressed is True  # new status/gate signal is still useful once
    assert route.no_progress_streak == 0
    progressed, _ = route.observe(key, boring)
    assert progressed is False
    assert route.no_progress_streak == 1
    interesting = {"executed_check": True, "output": {"adapter_result": {"status_code": 200, "body": '{"next":"/api/checkout/100/final","verified":false}'}}}
    progressed, signals = route.observe(key, interesting)
    assert progressed is True
    assert route.no_progress_streak == 0
    assert any(s.startswith("next:") for s in signals)


class _FakeResult:
    def __init__(self, status=404, body="not found"):
        self.status = status
        self.body = body

    def to_dict(self):
        return {"executed_check": True, "output": {"adapter_result": {"status_code": self.status, "body": self.body}}}


class _RepeatingExecutor:
    def __init__(self):
        self.calls = 0

    def execute(self, *args, **kwargs):
        self.calls += 1
        return _FakeResult(404, "same denial")


class _RepeatingKeyring:
    def generate(self, door, ctx):
        return [
            Key(key_id=f"k{i}", family=door.family, name=f"path_id_swap_{i}", request={"method": "POST", "url": f"http://shop.local/api/checkout/100?ts={i}", "json": {"discount": 100}, "role": "attacker"}, mutation_type="object_swap")
            for i in range(20)
        ]


def test_campaign_stops_repeated_no_progress_duplicates():
    door = _door()
    executor = _RepeatingExecutor()
    runner = MutationCampaignRunner(executor=executor, keyring=_RepeatingKeyring())
    result = runner.run(door, ctx={})
    assert executor.calls <= 3
    assert result.metadata["semantic_duplicates_skipped"] >= 1
