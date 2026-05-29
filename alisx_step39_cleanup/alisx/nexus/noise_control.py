from __future__ import annotations
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

NOISE = ('/_next/','.js','.css','/cdn-cgi/','/terms','/privacy','/fees','/risk-policy','/market-trading-rules','favicon','analytics','rum')
VALUE = ('graphql','kyc','wallet','account','affiliate','session','customer','security','token','balance','transaction','user')

@dataclass
class NoiseDecision:
    source: str
    verdict: str
    endpoint: str
    original_verdict: str
    reason: str
    keep: bool
    score: int


def _read(path: Path, fallback: Any) -> Any:
    try: return json.loads(path.read_text(encoding='utf-8'))
    except Exception: return fallback


def _score(item: dict[str, Any]) -> tuple[int,str]:
    text=json.dumps(item, default=str).lower()
    score=0; reasons=[]
    for v in VALUE:
        if v in text: score += 12; reasons.append(v)
    for n in NOISE:
        if n in text: score -= 25; reasons.append('noise:'+n)
    if 'duplicate query parameter' in text or 'hpp' in text: score -= int(os.getenv('ALISX_NOISE_HPP_PENALTY','20'))
    if 'private-looking' in text: score += 10
    if str(item.get('verdict','')).startswith('CONFIRMED'): score += 30
    return score, ', '.join(reasons[:8]) or 'generic'


def run_noise_control(reports_dir: str | Path='data/reports') -> list[NoiseDecision]:
    reports_dir=Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    decisions=[]
    threshold=int(os.getenv('ALISX_NOISE_KEEP_THRESHOLD','10'))
    for name in ('NEXUS_AUTO_ATTACK.json','PRECISION_HUNTER.json','WIDE_HUNTER_MATRIX.json','TRUE_CONFIRMED_VERIFIER.json'):
        data=_read(reports_dir/name, [])
        if isinstance(data,dict): data=data.get('results') or data.get('findings') or []
        if not isinstance(data,list): continue
        for item in data:
            if not isinstance(item,dict): continue
            score,reason=_score(item)
            endpoint=str(item.get('endpoint') or item.get('target') or '')
            original=str(item.get('verdict') or 'UNKNOWN')
            high_value = any(v in (endpoint + ' ' + json.dumps(item, default=str)).lower() for v in VALUE)
            keep=score>=threshold or high_value or original.startswith('IMPACT') or original.startswith('ACCESS_PROOF') or original.startswith('SAFE_BOUNDARY')
            verdict='KEEP' if keep else ('SIDE_CHANNEL_NOISE' if os.getenv('ALISX_KEEP_NOISE_AS_SIDE_CHANNEL','true').lower() in {'1','true','yes','on'} else 'SUPPRESS_NOISE')
            decisions.append(NoiseDecision(name, verdict, endpoint, original, reason, keep, score))
    decisions.sort(key=lambda x:(not x.keep,-x.score))
    (reports_dir/'NOISE_CONTROL.json').write_text(json.dumps([asdict(d) for d in decisions],indent=2,ensure_ascii=False),encoding='utf-8')
    kept=sum(1 for d in decisions if d.keep); suppressed=len(decisions)-kept
    lines=['# ALIS X — Noise Control','',f'- kept: **{kept}**',f'- suppressed: **{suppressed}**','', '## Kept high-value items']
    for d in [x for x in decisions if x.keep][:50]:
        lines += [f'- `{d.original_verdict}` score={d.score} `{d.endpoint}` — {d.reason}']
    lines += ['', '## Suppressed low-signal items']
    for d in [x for x in decisions if not x.keep][:50]:
        lines += [f'- `{d.original_verdict}` score={d.score} `{d.endpoint}` — {d.reason}']
    (reports_dir/'NOISE_CONTROL.md').write_text('\n'.join(lines),encoding='utf-8')
    return decisions
