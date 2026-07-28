from __future__ import annotations

import asyncio
import json
import time
import hashlib
import base64
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from playwright.async_api import async_playwright, Browser, Page

from stage1_mapper.env import env_csv, env_str, env_int, env_bool, load_dotenv


@dataclass
class ActorCaptureConfig:
    target_url: str
    allowed_hosts: list[str]
    output_dir: Path
    wait_seconds: int
    max_response_bytes: int
    actors: dict[str, str]

    @staticmethod
    def from_env() -> 'ActorCaptureConfig':
        load_dotenv('.env')
        target_url = env_str('ALISX_TARGET_URL', '').strip()
        allowed_hosts = env_csv('ALISX_ALLOWED_HOSTS', [])
        out = Path(env_str('ALISX_STAGE1_OUTPUT_DIR', 'out/stage1'))
        wait_seconds = env_int('ALISX_ACTOR_CAPTURE_WAIT_SECONDS', 0)
        max_response_bytes = env_int('ALISX_ACTOR_CAPTURE_MAX_RESPONSE_BYTES', 262144)
        actors = {
            'A': env_str('ALISX_ACTOR_A_CDP_URL', env_str('ALISX_CHROME_DEBUG_URL', 'http://127.0.0.1:9222')).strip(),
            'B': env_str('ALISX_ACTOR_B_CDP_URL', 'http://127.0.0.1:9333').strip(),
            'LOW': env_str('ALISX_ACTOR_LOW_CDP_URL', '').strip(),
        }
        actors = {k: v for k, v in actors.items() if v}
        return ActorCaptureConfig(target_url, allowed_hosts, out, wait_seconds, max_response_bytes, actors)

    def allowed_url(self, url: str) -> bool:
        try:
            host = (urlparse(url).hostname or '').lower()
        except Exception:
            return False
        if not host:
            return False
        hosts = [h.lower().strip() for h in self.allowed_hosts if h.strip()]
        if not hosts:
            return True
        for h in hosts:
            if h.startswith('*.') and host.endswith(h[1:]):
                return True
            if host == h or host.endswith('.' + h):
                return True
        return False


async def _pick_page(browser: Browser, cfg: ActorCaptureConfig) -> Page | None:
    pages: list[Page] = []
    for ctx in browser.contexts:
        pages.extend(ctx.pages)
    allowed = [p for p in pages if cfg.allowed_url(p.url)]
    return allowed[-1] if allowed else (pages[-1] if pages else None)


def _headers_to_str(headers: dict[str, Any] | None) -> dict[str, str]:
    return {str(k): str(v) for k, v in (headers or {}).items()}


async def _snapshot_actor(pw, actor: str, cdp_url: str, cfg: ActorCaptureConfig) -> dict[str, Any]:
    print(f'[ACTOR:{actor}] connecting {cdp_url}')
    browser = await pw.chromium.connect_over_cdp(cdp_url)
    page = await _pick_page(browser, cfg)
    if page is None:
        raise RuntimeError(f'Actor {actor}: no page in attached Chrome')
    requests: list[dict[str, Any]] = []
    responses: dict[str, dict[str, Any]] = {}
    cdp = await page.context.new_cdp_session(page)
    await cdp.send('Network.enable')

    def on_request(params: dict[str, Any]) -> None:
        req = params.get('request', {}) or {}
        url = str(req.get('url', ''))
        if not cfg.allowed_url(url):
            return
        requests.append({
            'actor': actor,
            'request_id': str(params.get('requestId', '')),
            'url': url,
            'method': str(req.get('method', 'GET')),
            'headers': _headers_to_str(req.get('headers')),
            'postData': req.get('postData'),
            'resourceType': str(params.get('type', '')),
            'source_page_url': page.url,
            'captured_at_epoch': time.time(),
        })

    def on_response(params: dict[str, Any]) -> None:
        res = params.get('response', {}) or {}
        url = str(res.get('url', ''))
        if not cfg.allowed_url(url):
            return
        rid = str(params.get('requestId', ''))
        responses[rid] = {
            'request_id': rid,
            'status': int(res.get('status', 0) or 0),
            'url': url,
            'headers': _headers_to_str(res.get('headers')),
            'mimeType': str(res.get('mimeType', '') or ''),
            'captured_at_epoch': time.time(),
        }

    cdp.on('Network.requestWillBeSent', on_request)
    cdp.on('Network.responseReceived', on_response)
    if cfg.target_url and (not page.url or page.url == 'about:blank'):
        try:
            await page.goto(cfg.target_url, wait_until='domcontentloaded', timeout=15000)
        except Exception as exc:
            print(f'[ACTOR:{actor}] goto warning: {type(exc).__name__}: {exc}')
    print(f'[ACTOR:{actor}] ready page={page.url}')
    return {'browser': browser, 'page': page, 'cdp': cdp, 'requests': requests, 'responses': responses}


async def capture_actors_async(wait_for_enter: bool = True) -> int:
    cfg = ActorCaptureConfig.from_env()
    cfg.output_dir.mkdir(parents=True, exist_ok=True)
    async with async_playwright() as pw:
        attached: dict[str, dict[str, Any]] = {}
        for actor, url in cfg.actors.items():
            try:
                attached[actor] = await _snapshot_actor(pw, actor, url, cfg)
            except Exception as exc:
                print(f'[ACTOR:{actor}] FAILED: {type(exc).__name__}: {exc}')
        if not attached:
            print('[ACTOR] no actors captured')
            return 2
        if wait_for_enter:
            print('[ACTOR] Browse BOTH accounts now. Press ENTER when workflows are complete.')
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, input, 'Press ENTER to snapshot actor sessions: ')
        elif cfg.wait_seconds > 0:
            print(f'[ACTOR] capturing for {cfg.wait_seconds}s')
            await asyncio.sleep(cfg.wait_seconds)
        summary = {'actors': [], 'created_at_epoch': time.time(), 'output_dir': str(cfg.output_dir)}
        for actor, data in attached.items():
            page: Page = data['page']
            browser: Browser = data['browser']
            try:
                cookies = await page.context.cookies()
            except Exception:
                cookies = []
            origins: list[dict[str, Any]] = []
            for p in page.context.pages:
                if not cfg.allowed_url(p.url):
                    continue
                try:
                    local = await p.evaluate('() => Object.fromEntries(Object.entries(localStorage))')
                except Exception:
                    local = {}
                try:
                    session = await p.evaluate('() => Object.fromEntries(Object.entries(sessionStorage))')
                except Exception:
                    session = {}
                origins.append({'url': p.url, 'localStorage': local, 'sessionStorage': session})
            reqs = data['requests']
            resps = data['responses']
            # Pull response bodies after the user finished browsing. This turns the recorder
            # into real workflow evidence, not just URL metadata. Bodies are truncated
            # by env ALISX_ACTOR_CAPTURE_MAX_RESPONSE_BYTES.
            for r in reqs:
                rid = r.get('request_id')
                if rid in resps:
                    rec = resps[rid]
                    ctype = (rec.get('headers', {}).get('content-type') or rec.get('mimeType') or '').lower()
                    if any(x in ctype for x in ['json', 'text', 'xml', 'graphql', 'javascript', 'html']):
                        try:
                            body_obj = await data['cdp'].send('Network.getResponseBody', {'requestId': rid})
                            body_txt = body_obj.get('body') or ''
                            if body_obj.get('base64Encoded'):
                                raw = base64.b64decode(body_txt)[:cfg.max_response_bytes]
                                try:
                                    sample = raw.decode('utf-8', 'replace')
                                except Exception:
                                    sample = ''
                            else:
                                sample = str(body_txt)[:cfg.max_response_bytes]
                            rec['body_sample'] = sample
                            rec['body_sha256'] = hashlib.sha256(sample.encode('utf-8', 'replace')).hexdigest()
                            rec['body_truncated'] = len(str(body_txt)) > cfg.max_response_bytes
                        except Exception as exc:
                            rec['body_error'] = type(exc).__name__ + ': ' + str(exc)[:240]
                    r['response'] = rec
            state = {
                'actor': actor,
                'cookies': cookies,
                'origins': origins,
                'captured_requests_count': len(reqs),
                'captured_at_epoch': time.time(),
                'source': 'attached_chrome_cdp',
                'cdp_url': cfg.actors[actor],
            }
            state_path = cfg.output_dir / f'session_{actor}.secrets.json'
            redacted_path = cfg.output_dir / f'session_{actor}.redacted.json'
            req_path = cfg.output_dir / f'captured_requests_{actor}.jsonl'
            state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding='utf-8')
            red = dict(state); red['cookies'] = [{'name': c.get('name'), 'domain': c.get('domain'), 'path': c.get('path')} for c in cookies]
            redacted_path.write_text(json.dumps(red, ensure_ascii=False, indent=2), encoding='utf-8')
            with req_path.open('w', encoding='utf-8') as f:
                for r in reqs:
                    f.write(json.dumps(r, ensure_ascii=False) + '\n')
            print(f'[ACTOR:{actor}] session={state_path} requests={len(reqs)} file={req_path}')
            summary['actors'].append({'actor': actor, 'session': str(state_path), 'requests': len(reqs), 'cdp_url': cfg.actors[actor]})
            await browser.close()
        (cfg.output_dir / 'actor_capture_summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
        print('[ACTOR] capture completed')
    return 0


def capture_actors() -> int:
    return asyncio.run(capture_actors_async(wait_for_enter=True))
