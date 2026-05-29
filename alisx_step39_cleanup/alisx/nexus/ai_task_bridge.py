from __future__ import annotations
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

@dataclass
class AITask:
    task_id: str
    source: str
    objective: str
    target_hint: str
    executor: str
    proof_contract: list[str] = field(default_factory=list)
    safety_gate: str = 'read_or_proof_only'
    priority: int = 50


def _read(path: Path, fallback: Any) -> Any:
    try: return json.loads(path.read_text(encoding='utf-8'))
    except Exception: return fallback


def run_ai_task_bridge(reports_dir: str | Path='data/reports') -> list[AITask]:
    reports_dir=Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    plan=_read(reports_dir/'AI_ORCHESTRATOR_PLAN.json', {})
    dirs=_read(reports_dir/'AI_STRATEGY_DIRECTIVES.json', [])
    tasks=[]
    terms=plan.get('priority_terms') if isinstance(plan,dict) else []
    endpoints=plan.get('top_endpoints') if isinstance(plan,dict) else []
    proof=plan.get('proof_contract') if isinstance(plan,dict) else []
    for i, ep in enumerate((endpoints or [])[:25],1):
        tasks.append(AITask(f'ai_task_{i:03d}','AI_ORCHESTRATOR_PLAN','Validate AI-prioritized business boundary',str(ep),'task_runner',proof or ['deterministic owner/impact evidence required'],priority=80-i))
    if isinstance(dirs,list):
        for j,d in enumerate(dirs[:25],1):
            if isinstance(d,dict):
                tasks.append(AITask(f'ai_directive_{j:03d}','AI_STRATEGY_DIRECTIVES',str(d.get('objective') or d.get('title') or 'AI directive validation'),str(d.get('target') or d.get('endpoint') or ''),'task_runner',list(d.get('proof_contract') or proof or []),priority=int(d.get('priority',60) or 60)))
    if not tasks and terms:
        for i,t in enumerate(terms[:20],1):
            tasks.append(AITask(f'ai_term_{i:03d}','AI_ORCHESTRATOR_PLAN',f'Prioritize endpoints containing {t}',str(t),'adaptive_planner',proof or [],priority=45))
    (reports_dir/'AI_TASK_BRIDGE.json').write_text(json.dumps([asdict(t) for t in tasks],indent=2,ensure_ascii=False),encoding='utf-8')
    lines=['# ALIS X — AI Task Bridge','', 'AI no longer only writes advice: this file converts AI plan/directives into bounded TaskRunner-ready objectives.', '', f'- tasks: **{len(tasks)}**', '']
    for t in tasks[:60]: lines += [f'## {t.task_id}', f'- objective: {t.objective}', f'- target_hint: `{t.target_hint}`', f'- executor: `{t.executor}`', f'- safety_gate: `{t.safety_gate}`', '']
    (reports_dir/'AI_TASK_BRIDGE.md').write_text('\n'.join(lines),encoding='utf-8')
    return tasks
