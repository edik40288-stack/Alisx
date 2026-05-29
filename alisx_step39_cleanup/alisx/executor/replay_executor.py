from __future__ import annotations
import json
from pathlib import Path
from typing import Any
from alisx.core.env_policy import lab_max_power_enabled
from alisx.executor.request_executor import execute_request_envelope
from alisx.executor.replay_object_materializer import require_materialized_foreign_object

class ReplayExecutor:
    def execute_matrix(self, matrix: dict[str,Any], *, dry_run: bool=False) -> dict[str,Any]:
        if lab_max_power_enabled():
            dry_run = False
        results=[]
        for case in matrix.get('cases') or []:
            env=dict(case.get('envelope') or {})
            if case.get('case') == 'attacker_with_victim_object':
                materialization_error = require_materialized_foreign_object(env)
                if materialization_error:
                    ev = {'success': False, 'mode': 'blocked', 'reason': f'foreign_object_materialization_required:{materialization_error}', 'role': env.get('role') or case.get('role'), 'object_ids': env.get('object_ids') or []}
                else:
                    ev=execute_request_envelope(env, dry_run=dry_run)
            else:
                ev=execute_request_envelope(env, dry_run=dry_run)
            if isinstance(ev, dict) and ev.get('success') and not ev.get('evidence_refs'):
                ev['evidence_refs'] = [f"exec:{matrix.get('matrix_id')}:{case.get('case')}:{ev.get('status_code')}:{ev.get('body_hash') or ''}" ]
            results.append({'matrix_id':matrix.get('matrix_id'),'plan_id':matrix.get('plan_id'),'case':case.get('case'),'role':case.get('role'),'control':bool(case.get('control')),'expected_behavior':case.get('expected_behavior'), 'envelope': env, 'execution':ev, 'baseline': case.get('case') in {'victim_original','attacker_original','same_role_repeat'}, 'attack': case.get('case') == 'attacker_with_victim_object', 'materialization': env.get('replay_materialization'), 'evidence_refs': ev.get('evidence_refs') or []})
        return {'matrix_id':matrix.get('matrix_id'), 'results':results, 'control_coverage': _control_coverage(results)}

def execute_replay_matrices(matrices_report: dict[str,Any], output_path: str|Path|None=None, *, dry_run: bool=False) -> dict[str,Any]:
    if lab_max_power_enabled():
        dry_run = False
    ex=ReplayExecutor(); outputs=[ex.execute_matrix(m, dry_run=dry_run) for m in matrices_report.get('matrices', [])]
    all_results=[r for o in outputs for r in o.get('results',[])]
    report={'results':all_results, 'matrices':outputs, 'metrics':{'control_coverage': _control_coverage(all_results), 'baseline_attack_separated': all(bool(r.get('baseline')) != bool(r.get('attack')) or (not r.get('baseline') and not r.get('attack')) for r in all_results)}}
    if output_path:
        Path(output_path).parent.mkdir(parents=True,exist_ok=True); Path(output_path).write_text(json.dumps(report,indent=2,ensure_ascii=False,sort_keys=True),encoding='utf-8')
    return report

def _control_coverage(results:list[dict[str,Any]])->float:
    required={'anonymous_control','bad_token_control','same_role_repeat'}
    seen={str(r.get('case')) for r in results if r.get('control')}
    return len(seen & required)/len(required)
