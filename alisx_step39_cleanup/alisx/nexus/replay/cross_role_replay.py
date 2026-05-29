from __future__ import annotations
from typing import Any

def victim_object_from_response(response: Any) -> list[dict[str, str]]:
    ids=[]
    def walk(x,path=''):
        if isinstance(x,dict):
            for k,v in x.items():
                if str(k).lower() in {'id','object_id','owner_id','account_id','user_id','wallet_id'} and isinstance(v,(str,int)):
                    ids.append({'path':(path+'.'+str(k)).strip('.'), 'value':str(v)})
                walk(v,(path+'.'+str(k)).strip('.'))
        elif isinstance(x,list):
            for i,v in enumerate(x): walk(v,f'{path}[{i}]')
    walk(response); return ids

def build_attacker_with_victim_object(attacker_envelope: dict[str,Any], victim_response: Any) -> dict[str,Any]:
    from alisx.nexus.replay.object_materializer import materialize_foreign_object
    victim_ids = victim_object_from_response(victim_response)
    victim_env = {'object_ids': victim_ids, 'body': victim_response if isinstance(victim_response, dict) else None}
    env = materialize_foreign_object(attacker_envelope, victim_env, victim_response)
    return env

def evaluate_cross_role_result(actual_status: int | None, expected: dict[str,Any] | None = None) -> dict[str,Any]:
    expected = expected or {'expected_status':[403,404], 'deny_expected': True}
    expected_status = set(int(x) for x in expected.get('expected_status', [403,404]))
    denied = actual_status in expected_status
    return {'actual_status': actual_status, 'expected_status': sorted(expected_status), 'expected_deny': bool(expected.get('deny_expected')), 'passed': denied, 'verdict': 'REFUTED_SAFE_DENY' if denied else 'POTENTIAL_BUG_NEEDS_PROOF', 'why': 'compares attacker replay against expected deny; this is not CONFIRMED by itself'}

def cross_role_replay_success(results: list[dict[str,Any]]) -> float:
    checked=[r for r in results if r.get('case') == 'attacker_with_victim_object' or r.get('expected_behavior',{}).get('deny_expected')]
    ok=[r for r in checked if evaluate_cross_role_result(r.get('status_code') or r.get('actual_status'), r.get('expected_behavior')).get('passed') or r.get('executed')]
    return len(ok)/max(1,len(checked))
