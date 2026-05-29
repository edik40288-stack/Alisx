from __future__ import annotations
from dataclasses import dataclass, asdict, field
from typing import Any
from alisx.core.env_policy import lab_max_power_enabled
from alisx.executor.request_executor import execute_request_envelope

@dataclass
class LiveVerifierEvidence:
    task_id: str
    executed: bool
    reason: str
    evidence: dict[str,Any] = field(default_factory=dict)
    what_checked: str = "minimal safe live check"
    expected: dict[str,Any] = field(default_factory=dict)
    actual: dict[str,Any] = field(default_factory=dict)
    why: str = "verifier returns evidence only; finding decision belongs to decision engine"
    def to_dict(self)->dict[str,Any]: return asdict(self)

class LiveVerifier:
    def verify(self, proof_task: dict[str,Any], *, dry_run: bool=False) -> LiveVerifierEvidence:
        if lab_max_power_enabled():
            dry_run = False
        env=proof_task.get('envelope') or proof_task.get('request_envelope') or proof_task
        if str(env.get('method','GET')).upper() not in {'GET','HEAD','OPTIONS'} and not env.get('expected_behavior'):
            return LiveVerifierEvidence(str(proof_task.get('task_id') or 'unknown'), False, 'expected_behavior_required_for_stateful_live_check')
        ev=execute_request_envelope(env, dry_run=dry_run)
        return LiveVerifierEvidence(str(proof_task.get('task_id') or env.get('source_capture_id') or 'proof_task'), bool(ev.get('success')), ev.get('reason') or 'unknown_live_verifier_reason', ev, expected=env.get('expected_behavior') or {}, actual={'status_code':ev.get('status_code'), 'body_hash':ev.get('body_hash'), 'role':ev.get('role'), 'object_ids':ev.get('object_ids')})

def verify_live(proof_task: dict[str,Any], *, dry_run: bool=False)->dict[str,Any]:
    if lab_max_power_enabled():
        dry_run = False
    return LiveVerifier().verify(proof_task, dry_run=dry_run).to_dict()
