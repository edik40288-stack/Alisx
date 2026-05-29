from __future__ import annotations

"""Adaptive Replay Rescue.

Converts replay pressure into an execution contract. It never fabricates a
confirmed proof and does not send new traffic; it classifies unstable replay
into usable captured-evidence fallback, boundary-usable replay, or needs-recapture.
"""

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

NOISE_RE = re.compile(r"(_next/static|/static/|/cdn-cgi/rum|telemetry|analytics|\.js($|\?)|\.css($|\?))", re.I)
HIGH_VALUE_RE = re.compile(r"(graphql|wallet|withdraw|deposit|kyc|session|oauth|account|transaction|beneficiar|security|affiliate)", re.I)


def _read(path: Path, default: Any) -> Any:
    try: return json.loads(path.read_text(encoding='utf-8'))
    except Exception: return default


def _rows(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list): return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        out=[]
        for k in ('signals','results','rows','threads','execution_steps','routes','ladders','elite_proof_threads'):
            if isinstance(data.get(k), list): out.extend(x for x in data[k] if isinstance(x, dict))
        return out
    return []


def _ep(row: dict[str, Any]) -> str:
    ep = str(row.get('endpoint') or row.get('target') or row.get('url') or row.get('route') or row.get('root_surface') or '')
    if ep.startswith(('GET ','POST ','PUT ','PATCH ','DELETE ')):
        return ep.split(' ',1)[1]
    return ep


def _method(row: dict[str, Any]) -> str:
    ep = str(row.get('endpoint') or '')
    if ep.startswith(('GET ','POST ','PUT ','PATCH ','DELETE ')): return ep.split(' ',1)[0]
    return str(row.get('method') or 'GET').upper()


def _family(blob: str) -> str:
    b=blob.lower()
    for f in ('wallet','withdraw','kyc','session','graphql','account','transaction','deposit','security','affiliate'):
        if f in b: return f
    return 'business_logic'

@dataclass
class RescueSignal:
    signal_id: str
    endpoint: str
    method: str
    family: str
    status: str
    rescue_score: int
    observations: int
    errors: int
    ready_sources: int
    reason: str
    safe_use: str
    sources: list[str] = field(default_factory=list)

@dataclass
class ReplayRescueResult:
    generated_at: float
    signal_count: int
    rescued_count: int
    boundary_usable_count: int
    unstable_count: int
    signals: list[RescueSignal]
    next_best_actions: list[str]


def run_adaptive_replay_rescue(reports_dir: str | Path = 'data/reports', proofs_dir: str | Path = 'data/proofs', top: int = 160) -> ReplayRescueResult:
    reports_dir=Path(reports_dir); proofs_dir=Path(proofs_dir); reports_dir.mkdir(parents=True, exist_ok=True); proofs_dir.mkdir(parents=True, exist_ok=True)
    sources = ['ROUTE_MEMORY_REPLAY.json','WIDE_HUNTER_MATRIX.json','PRECISION_HUNTER.json','DETERMINISTIC_REPLAY_CORE.json','PROOF_CONVERGENCE_ENGINE.json','EXECUTION_PRIORITY_PLAN.json','BOUNDARY_LADDER.json']
    agg: dict[str, dict[str, Any]] = {}
    for src in sources:
        for row in _rows(_read(reports_dir/src, {})):
            ep=_ep(row); method=_method(row)
            if not ep or NOISE_RE.search(ep) or not HIGH_VALUE_RE.search(ep + ' ' + json.dumps(row, default=str).lower()): continue
            key=f'{method} {ep}'[:260]
            rec=agg.setdefault(key, {'endpoint':ep, 'method':method, 'family':_family(key+json.dumps(row,default=str)), 'obs':0, 'err':0, 'ready':0, 'protected':0, 'sources':set()})
            rec['obs'] += 1; rec['sources'].add(src)
            blob=json.dumps(row, ensure_ascii=False, default=str).lower()
            verdict=str(row.get('verdict') or row.get('status') or '').upper()
            if 'error' in blob or 'failed' in blob or 'ROUTE_REPLAY_ERROR' in verdict or 'REPLAY_FAILED' in verdict: rec['err'] += 1
            if 'ready' in blob or 'checked' in blob or 'DETERMINISTIC' in verdict or 'SAFE_BOUNDARY_READY' in verdict: rec['ready'] += 1
            if 'protected' in blob or 'blocked' in blob or '403' in blob: rec['protected'] += 1
    out=[]
    for key, rec in agg.items():
        score = 20 + min(28, rec['obs']*4) + min(32, rec['ready']*10) + min(18, rec['protected']*6) - min(42, rec['err']*12)
        if rec['family'] in {'wallet','withdraw','kyc','session','graphql','account'}: score += 8
        score=max(0,min(100,score))
        if score >= 74 and rec['err'] <= max(1, rec['ready']):
            status='REPLAY_RESCUED_READY'; reason='enough ready/protected observations to use as bounded proof input'
            safe_use='proof_convergence_allowed'
        elif score >= 55:
            status='REPLAY_RESCUED_BOUNDARY_USABLE'; reason='usable at safe boundary, not enough for confirmed claim'
            safe_use='boundary_only'
        else:
            status='REPLAY_RESCUE_RECAPTURE'; reason='too unstable; recapture same flow before claim'
            safe_use='capture_target_only'
        out.append(RescueSignal(f'replay_rescue_{len(out)+1:03d}', rec['endpoint'], rec['method'], rec['family'], status, score, rec['obs'], rec['err'], rec['ready'], reason, safe_use, sorted(rec['sources'])))
    out.sort(key=lambda s: (s.status=='REPLAY_RESCUE_RECAPTURE', -s.rescue_score, s.endpoint))
    out=out[:top]
    result=ReplayRescueResult(time.time(), len(out), sum(1 for s in out if s.status=='REPLAY_RESCUED_READY'), sum(1 for s in out if s.status in {'REPLAY_RESCUED_READY','REPLAY_RESCUED_BOUNDARY_USABLE'}), sum(1 for s in out if s.status=='REPLAY_RESCUE_RECAPTURE'), out, [
        'Use rescued replay only inside proof convergence contracts.',
        'Never confirm from rescued replay alone; require owner/capability evidence.',
        'Recapture routes marked REPLAY_RESCUE_RECAPTURE with both roles on the same screen.',
    ])
    payload=asdict(result)
    (reports_dir/'ADAPTIVE_REPLAY_RESCUE.json').write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding='utf-8')
    (reports_dir/'RESCUED_REPLAY_SIGNALS.json').write_text(json.dumps([asdict(s) for s in out], indent=2, ensure_ascii=False, default=str), encoding='utf-8')
    lines=['# ALIS X — Adaptive Replay Rescue','',f'- signal_count: **{result.signal_count}**',f'- rescued_count: **{result.rescued_count}**',f'- boundary_usable_count: **{result.boundary_usable_count}**',f'- unstable_count: **{result.unstable_count}**','','## Top rescue signals']
    for s in out[:60]:
        lines += [f'### {s.signal_id} — {s.status}', f'- score: **{s.rescue_score}**', f'- route: `{s.method} {s.endpoint}`', f'- obs={s.observations} ready={s.ready_sources} errors={s.errors}', f'- safe_use: `{s.safe_use}`', '']
    (reports_dir/'ADAPTIVE_REPLAY_RESCUE.md').write_text('\n'.join(lines), encoding='utf-8')
    return result
