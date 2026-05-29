from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _read(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return None


def build_super_operator_brief(reports_dir: str | Path = 'data/reports', proofs_dir: str | Path = 'data/proofs') -> dict[str, Any]:
    reports_dir, proofs_dir = Path(reports_dir), Path(proofs_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    auto = _read(reports_dir / 'NEXUS_AUTO_ATTACK.json') or []
    effectiveness = _read(reports_dir / 'MODULE_EFFECTIVENESS.json') or {}
    full = _read(reports_dir / 'FULL_AUTO_SUMMARY.json') or {}
    proof_index = _read(proofs_dir / 'PROOF_INDEX.json') or []
    convergence = _read(reports_dir / 'PROOF_CONVERGENCE_ENGINE.json') or {}
    bounded = _read(reports_dir / 'BOUNDED_PROOF_THREADS.json') or []

    counts: dict[str, int] = {}
    for x in auto if isinstance(auto, list) else []:
        v = str(x.get('verdict', 'UNKNOWN'))
        counts[v] = counts.get(v, 0) + 1
    top_suspects = [x for x in (bounded if isinstance(bounded, list) else []) if str(x.get('verdict','')) in {'DETERMINISTIC_PROOF_READY','SAFE_BOUNDARY_READY','MAX_POWER_EXECUTION_READY'}][:20]
    if not top_suspects:
        top_suspects = [x for x in (auto if isinstance(auto, list) else []) if str(x.get('verdict','')) in {'SUSPECT'} or str(x.get('verdict','')).startswith('CONFIRMED')][:20]
    top_targets = (effectiveness.get('top_endpoints') or [])[:20]

    data = {
        'auto_attack_counts': counts,
        'proofs_total': len(proof_index) if isinstance(proof_index, list) else (len(bounded) if isinstance(bounded, list) else 0),
        'bounded_proof_threads': len(bounded) if isinstance(bounded, list) else 0,
        'converged_proof_threads': convergence.get('converged_count', 0) if isinstance(convergence, dict) else 0,
        'top_targets': top_targets,
        'top_suspects': top_suspects,
        'stage_count': len(full.get('stages', [])) if isinstance(full, dict) else 0,
    }
    (reports_dir / 'SUPER_OPERATOR_BRIEF.json').write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding='utf-8')

    lines = ['# ALIS X — Super Operator Brief', '', 'One file to read after a run. It tells you whether the bot found anything, what it actually tested, and which command/report to open next.', '']
    lines += ['## Verdict counts']
    if counts:
        for k, v in sorted(counts.items()): lines.append(f'- **{k}**: {v}')
    else:
        lines.append('- no auto-attack results found')
    lines += ['', '## What to open first', '', '```powershell', 'notepad .\\data\\proofs\\PROOF_INDEX.md', 'notepad .\\data\\reports\\MODULE_EFFECTIVENESS.md', 'notepad .\\data\\reports\\NEXUS_AUTO_ATTACK.md', '```', '']
    lines += ['## Strongest targets the bot saw', '']
    for i, t in enumerate(top_targets[:15], 1):
        lines += [f"### {i}. `{t.get('endpoint')}` score={t.get('value_score')}", f"- roles: `{', '.join(t.get('roles', []))}`", f"- reason: {t.get('reason')}", f"- templates: `{', '.join(t.get('recommended_templates', []))}`", '']
    lines += ['## Suspects / confirmed proofs', '']
    if top_suspects:
        for i, s in enumerate(top_suspects[:15], 1):
            lines += [f"### {i}. {s.get('verdict')} — {s.get('template')}", f"- endpoint: `{s.get('method')} {s.get('endpoint')}`", f"- reason: {s.get('reason')}", f"- command: `{s.get('command','')}`", '']
    else:
        lines.append('No CONFIRMED/SUSPECT proof in this run. Check MODULE_EFFECTIVENESS.md for what was actually covered and what was only passive/guided.')
    (reports_dir / 'SUPER_OPERATOR_BRIEF.md').write_text('\n'.join(lines), encoding='utf-8')
    return data
