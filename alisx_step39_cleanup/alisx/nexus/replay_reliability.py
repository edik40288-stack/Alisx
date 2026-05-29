from __future__ import annotations
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

@dataclass
class ReplayHealth:
    total: int
    replay_ok: int
    replay_failed: int
    replay_degraded: int
    timeouts: int
    reliability_score: int
    main_blocker: str
    recommended_mode: str


def _read(path: Path, fallback: Any) -> Any:
    try: return json.loads(path.read_text(encoding='utf-8'))
    except Exception: return fallback


def run_replay_reliability(reports_dir: str | Path='data/reports') -> list[ReplayHealth]:
    reports_dir=Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    data=[]
    for n in ('NEXUS_AUTO_ATTACK.json','PRECISION_HUNTER.json','WIDE_HUNTER_MATRIX.json'):
        x=_read(reports_dir/n, [])
        if isinstance(x, dict): x=x.get('results') or x.get('findings') or []
        if isinstance(x, list): data += [i for i in x if isinstance(i, dict)]
    total=len(data)
    def c(term): return sum(1 for i in data if term in str(i.get('verdict','')).upper() or term in json.dumps(i,default=str).upper())
    failed=c('REPLAY_FAILED')
    degraded=c('REPLAY_DEGRADED')
    timeouts=c('TIMEOUT')
    ok=sum(1 for i in data if any(t in str(i.get('verdict','')).upper() for t in ('CONFIRMED','PROTECTED','SUSPECT','CHECKED')))-failed-degraded-timeouts
    score=100 if total==0 else max(0, min(100, int(((total-failed-degraded-timeouts*0.5)/total)*100)))
    blocker='healthy' if score>=80 else ('live browser/context mismatch' if failed>degraded else 'unstable route/action replay')
    mode='action_route_replay_first' if score<80 else 'validation_first_normal'
    res=ReplayHealth(total, max(0,ok), failed, degraded, timeouts, score, blocker, mode)
    (reports_dir/'REPLAY_RELIABILITY.json').write_text(json.dumps([asdict(res)],indent=2,ensure_ascii=False),encoding='utf-8')
    lines=['# ALIS X — Replay Reliability','',f'- total replay-related results: **{total}**',f'- replay_ok_like: **{max(0,ok)}**',f'- replay_failed: **{failed}**',f'- replay_degraded: **{degraded}**',f'- timeouts: **{timeouts}**',f'- reliability_score: **{score}/100**',f'- main_blocker: `{blocker}`',f'- recommended_mode: `{mode}`','', '## What this controls','Replay reliability is now a pipeline gate: weak replay means findings stay SUSPECT/NEEDS_REPLAY instead of being reported as hard confirmed.']
    (reports_dir/'REPLAY_RELIABILITY.md').write_text('\n'.join(lines),encoding='utf-8')
    return [res]
