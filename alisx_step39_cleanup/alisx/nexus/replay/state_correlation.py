from __future__ import annotations
import hashlib, json
from typing import Any

def _hash(x:Any)->str: return hashlib.sha256(json.dumps(x,sort_keys=True,default=str).encode()).hexdigest()[:20]
def state_delta(before:Any, after:Any)->dict[str,Any]:
    return {'before_hash':_hash(before),'after_hash':_hash(after),'changed':_hash(before)!=_hash(after),'before_state':before,'after_state':after}
def correlate_state(before_response:Any=None, after_response:Any=None, before_account_state:Any=None, after_account_state:Any=None, expected_state:Any=None, actor_role:str='', object_owner:str='')->dict[str,Any]:
    response_delta=state_delta(before_response, after_response)
    account_delta=state_delta(before_account_state, after_account_state)
    expected_hash=_hash(expected_state) if expected_state is not None else None
    actual_hash=_hash(after_account_state if after_account_state is not None else after_response)
    return {'response_delta':response_delta,'account_state_delta':account_delta,'expected_state':expected_state,'actual_state': after_account_state if after_account_state is not None else after_response,'expected_hash':expected_hash,'actual_hash':actual_hash,'state_delta': response_delta['changed'] or account_delta['changed'],'actor_role':actor_role,'object_owner':object_owner,'correlated': True, 'why':'compares before/after response and account state; state change alone is not a vulnerability without expected/owner context'}
def state_correlation_rate(items:list[dict[str,Any]])->float:
    return sum(1 for x in items if x.get('correlated') or ('before_hash' in str(x) and 'after_hash' in str(x)))/max(1,len(items))
