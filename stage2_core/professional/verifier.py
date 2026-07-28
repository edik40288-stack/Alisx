from __future__ import annotations
from stage2_core.models import RequestSpec
from stage2_core.replay import ReplayEngine
from stage2_core.env import env_bool, env_int
from .models import ProfessionalCheck


def verify(replay: ReplayEngine, baseline_spec: RequestSpec, check: ProfessionalCheck, detector) -> dict:
    if not env_bool("ALISX_V6_VERIFY_FINDINGS", True):
        return {"enabled": False, "verified": False, "reason": "disabled"}
    runs = max(1, env_int("ALISX_V6_VERIFY_REPLAY_COUNT", 2))
    stable = 0
    for _ in range(runs):
        b = replay.send(baseline_spec)
        a_body = check.body_text.encode() if check.body_text is not None else None
        a_spec = RequestSpec(check.endpoint_id, check.method, check.url, check.headers, a_body, check.body_text, check.content_type, [])
        a = replay.send(a_spec)
        if detector(b, a)[0]:
            stable += 1
    return {"enabled": True, "runs": runs, "stable_runs": stable, "verified": stable == runs}
