from __future__ import annotations
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

UUID_RE=re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')

@dataclass
class StatefulImpactTask:
    task_id: str
    chain_source: str
    phase: str
    endpoint: str
    objective: str
    required_evidence: list[str]=field(default_factory=list)
    status: str='READY_FOR_VALIDATION'
    priority: int=50


def _read(path: Path, fallback: Any) -> Any:
    try: return json.loads(path.read_text(encoding='utf-8'))
    except Exception: return fallback


def _endpoint(x: dict[str,Any]) -> str:
    return str(x.get('endpoint') or x.get('target') or x.get('url') or x.get('target_hint') or '')


def run_stateful_impact_executor(reports_dir: str | Path='data/reports') -> list[StatefulImpactTask]:
    reports_dir=Path(reports_dir); reports_dir.mkdir(parents=True,exist_ok=True)
    sources=[]
    for name in ('CHAIN_BUILDER.json','ADAPTIVE_ATTACK_PLANNER.json','BUSINESS_LOGIC_DIRECTOR.json','EVIDENCE_CHAIN_EXECUTOR.json','AI_TASK_BRIDGE.json'):
        data=_read(reports_dir/name, [])
        if isinstance(data,dict): data=data.get('chains') or data.get('tasks') or data.get('directives') or []
        if isinstance(data,list):
            for x in data:
                if isinstance(x,dict): x['_source']=name; sources.append(x)
    tasks=[]
    for i,x in enumerate(sources[:120],1):
        ep=_endpoint(x)
        blob=json.dumps(x,default=str).lower()
        ids=UUID_RE.findall(blob)
        priority=70 if any(t in blob for t in ('wallet','kyc','session','affiliate','account','graphql')) else 45
        phase='entity_to_boundary_to_impact' if ids else 'route_to_boundary_to_impact'
        req=['original replay matches captured status','attacker/victim role known','expected owner != actual owner OR business-impact field exposed','proof command reproduces result']
        tasks.append(StatefulImpactTask(f'stateful_{i:03d}',str(x.get('_source')),phase,ep, 'Execute chain as stateful validation: create/observe state, carry entity, verify boundary, prove impact', req, priority=priority))
    tasks.sort(key=lambda t:-t.priority)
    (reports_dir/'STATEFUL_IMPACT_EXECUTOR.json').write_text(json.dumps([asdict(t) for t in tasks],indent=2,ensure_ascii=False),encoding='utf-8')
    lines=['# ALIS X — Stateful Impact Executor','', 'This stage binds chains into a single proof-first validation queue: state → entity → boundary → impact.', '', f'- tasks: **{len(tasks)}**','']
    for t in tasks[:60]:
        lines += [f'## {t.task_id}', f'- source: `{t.chain_source}`', f'- phase: `{t.phase}`', f'- endpoint: `{t.endpoint}`', f'- priority: **{t.priority}**', '- required evidence:']
        for r in t.required_evidence: lines.append(f'  - {r}')
        lines.append('')
    (reports_dir/'STATEFUL_IMPACT_EXECUTOR.md').write_text('\n'.join(lines),encoding='utf-8')
    return tasks
