from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from .actor_capture import capture_actors
from .preflight import run_preflight
from stage2_core.config import Stage2Config
from stage2_core.runner import run_stage2
from stage3_verifier.config import Stage3Config
from stage3_verifier.runner import verify_all as stage3_verify_all
from stage1_mapper.env import load_dotenv, env_bool


def _extract_v9(summary: dict[str, Any]) -> dict[str, Any]:
    v9 = summary.get('professional_real_matrix_v9')
    return v9 if isinstance(v9, dict) else {}


def _artifact_paths(cfg2: Stage2Config) -> dict[str, str]:
    base = cfg2.output_dir / 'professional_real_matrix_v9'
    return {
        'summary': str(base / 'summary.json'),
        'report': str(base / 'report.md'),
        'target_scores': str(base / 'target_scores.json'),
        'selected_targets': str(base / 'selected_targets.json'),
        'object_corpus': str(base / 'object_corpus.json'),
        'checks': str(base / 'checks.jsonl'),
        'findings': str(base / 'findings.jsonl'),
        'verified_findings': str(base / 'verified_findings.jsonl'),
        'global_findings_for_stage3': str(cfg2.output_dir / 'findings.jsonl'),
    }


def _print_result(v9: dict[str, Any], artifacts: dict[str, str]) -> None:
    print('ALISX real-target result')
    keys = ['actors','endpoints_from_capture','selected_targets','baseline_executed','checks_generated','checks_executed','requests_sent','object_refs','object_refs_by_actor','findings','verified_findings','transport_errors','crash_count']
    for k in keys:
        print(f'{k}: {v9.get(k)}')
    print('quality_gate:', json.dumps(v9.get('quality_gate', {}), ensure_ascii=False))
    print('artifact_paths:')
    for k,v in artifacts.items():
        print(f'  {k}: {v}')


def run_real_target(skip_capture: bool = False, skip_stage3: bool = False, fail_on_gate: bool = True, require_verified: bool = False) -> int:
    load_dotenv('.env')
    rc = run_preflight(soft=skip_capture)
    if rc != 0:
        return rc
    if not skip_capture:
        rc_cap = capture_actors()
        if rc_cap != 0:
            return rc_cap
    cfg2 = Stage2Config.from_env()
    summary2 = run_stage2(cfg2)
    v9 = _extract_v9(summary2)
    artifacts = _artifact_paths(cfg2)
    _print_result(v9, artifacts)
    gate = v9.get('quality_gate') if isinstance(v9.get('quality_gate'), dict) else {}
    if fail_on_gate and gate and not gate.get('passed'):
        print('ALISX real-target: FAIL quality_gate')
        return 3
    if require_verified and int(v9.get('verified_findings') or 0) <= 0:
        print('ALISX real-target: FAIL no verified findings')
        return 4
    if not skip_stage3:
        cfg3 = Stage3Config.from_env()
        summary3 = asyncio.run(stage3_verify_all(cfg3))
        print('stage3_summary:', json.dumps(summary3, ensure_ascii=False, indent=2))
    return 0
