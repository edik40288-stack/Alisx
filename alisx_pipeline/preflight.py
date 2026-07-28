from __future__ import annotations

import json
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import urlopen
from urllib.error import URLError

from stage1_mapper.env import load_dotenv, env_str, env_csv, env_bool


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


def _http_json(url: str, timeout: float = 2.0) -> tuple[bool, str]:
    try:
        with urlopen(url, timeout=timeout) as r:
            body = r.read(4096).decode('utf-8', 'replace')
            try:
                data = json.loads(body)
                return True, str(data.get('Browser') or data.get('webSocketDebuggerUrl') or 'CDP reachable')
            except Exception:
                return True, body[:160]
    except Exception as exc:
        return False, f'{type(exc).__name__}: {exc}'


def _check_target() -> Check:
    target = env_str('ALISX_TARGET_URL', '').strip()
    p = urlparse(target)
    ok = bool(p.scheme in {'http','https'} and p.netloc)
    return Check('target_url', ok, target or 'empty')


def _check_hosts() -> Check:
    hosts = env_csv('ALISX_ALLOWED_HOSTS', [])
    ok = bool(hosts)
    return Check('allowed_hosts', ok, ','.join(hosts) if hosts else 'empty')


def _check_cdp(actor: str, env_name: str, required: bool) -> Check:
    cdp = env_str(env_name, '').strip()
    if not cdp:
        return Check(f'cdp_{actor}', not required, 'not configured')
    ok, detail = _http_json(cdp.rstrip('/') + '/json/version')
    return Check(f'cdp_{actor}', ok, f'{cdp} :: {detail}')


def _check_paths() -> list[Check]:
    out1 = Path(env_str('ALISX_STAGE1_OUTPUT_DIR', 'out/stage1'))
    out2 = Path(env_str('ALISX_STAGE2_OUTPUT_DIR', 'out/stage2'))
    return [Check('stage1_output_dir_parent', out1.parent.exists() or str(out1.parent)=='.', str(out1)), Check('stage2_output_dir_parent', out2.parent.exists() or str(out2.parent)=='.', str(out2))]


def run_preflight(soft: bool = False) -> int:
    load_dotenv('.env')
    checks: list[Check] = []
    checks.append(_check_target())
    checks.append(_check_hosts())
    checks.append(_check_cdp('A', 'ALISX_ACTOR_A_CDP_URL', True))
    checks.append(_check_cdp('B', 'ALISX_ACTOR_B_CDP_URL', env_bool('ALISX_V10_REQUIRE_ACTOR_B', True)))
    low_required = env_bool('ALISX_V10_REQUIRE_LOW_ACTOR', False)
    checks.append(_check_cdp('LOW', 'ALISX_ACTOR_LOW_CDP_URL', low_required))
    checks.extend(_check_paths())

    failed = [c for c in checks if not c.ok]
    print('ALISX real-target preflight')
    for c in checks:
        mark = 'OK' if c.ok else 'FAIL'
        print(f'[{mark}] {c.name}: {c.detail}')
    if failed:
        print('preflight_result: FAIL')
        return 0 if soft else 2
    print('preflight_result: OK')
    return 0
