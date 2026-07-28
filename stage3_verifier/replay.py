from __future__ import annotations

import asyncio
import copy
import json
import re
import time
from typing import Any

from .config import Stage3Config
from .context import IsolatedContext
from .models import RequestSpec, VerificationAttempt, ResponseRecord
from .rate_limit import AdaptiveRateLimiter

_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_VAR_KEY_RE = re.compile(r"(^id$|_id$|Id$|token|csrf|xsrf|session|cart|checkout|order|invoice|nonce)", re.I)


def _replace_placeholders(value: Any, variables: dict[str, Any]) -> Any:
    if isinstance(value, str):
        def repl(m):
            key = m.group(1)
            if key in variables:
                return str(variables[key])
            lk = key.lower()
            return str(variables.get(lk, m.group(0)))
        return _PLACEHOLDER_RE.sub(repl, value)
    if isinstance(value, list):
        return [_replace_placeholders(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: _replace_placeholders(v, variables) for k, v in value.items()}
    return value


def _apply_variables(req: RequestSpec, variables: dict[str, Any]) -> RequestSpec:
    cloned = copy.deepcopy(req)
    cloned.url = _replace_placeholders(cloned.url, variables)
    cloned.headers = _replace_placeholders(cloned.headers, variables)
    cloned.cookies = _replace_placeholders(cloned.cookies, variables)
    cloned.query = _replace_placeholders(cloned.query, variables)
    cloned.json_body = _replace_placeholders(cloned.json_body, variables)
    cloned.data = _replace_placeholders(cloned.data, variables)
    cloned.raw_body = _replace_placeholders(cloned.raw_body, variables)
    return cloned


def _extract_from_obj(obj: Any, out: dict[str, Any]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (str, int, float, bool)) and _VAR_KEY_RE.search(str(k)):
                out[str(k)] = v
                out[str(k).lower()] = v
            _extract_from_obj(v, out)
    elif isinstance(obj, list):
        for item in obj[:100]:
            _extract_from_obj(item, out)


def _extract_variables(resp: ResponseRecord) -> dict[str, Any]:
    out: dict[str, Any] = {}
    body = resp.json()
    if body is not None:
        _extract_from_obj(body, out)
    for k, v in (resp.headers or {}).items():
        if _VAR_KEY_RE.search(k):
            out[k] = v
            out[k.lower()] = v
    return out


class ProofReplayEngine:
    """Replays full baseline/setup/mutation chain N times in isolated contexts.

    During a chain replay, JSON/header variables found in earlier responses are
    stored and substituted into later requests that contain placeholders such as
    {cart_id}, {csrf_token}, {order_id}, etc. This is a bounded workflow variable
    extraction layer, not a broad exploit engine.
    """

    def __init__(self, config: Stage3Config):
        self.config = config
        self.rate_limiter = AdaptiveRateLimiter(config.rate_limit_rps, config.auto_adapt_rate)

    async def replay_chain(self, chain: list[RequestSpec], session_secrets: dict[str, Any]) -> list[VerificationAttempt]:
        attempts: list[VerificationAttempt] = []
        for i in range(self.config.proof_replay_count):
            started = time.perf_counter()
            context = IsolatedContext(
                mode=self.config.isolation_mode,
                allowed_hosts=self.config.allowed_hosts,
                network_enabled=self.config.network_enabled,
            )
            responses: list[ResponseRecord] = []
            error = None
            variables: dict[str, Any] = {}
            try:
                await context.create(session_secrets)
                # Optional fresh-auth step if Stage 1/2 supplied a safe auth recipe.
                await context.authenticate(session_secrets.get("fresh_auth") or session_secrets.get("auth_flow") or {})
                for req in chain:
                    req = _apply_variables(req, variables)
                    req.timeout_seconds = req.timeout_seconds or self.config.request_timeout_seconds
                    await self.rate_limiter.wait()
                    resp = await context.execute_request(req)
                    responses.append(resp)
                    variables.update(_extract_variables(resp))
                    self.rate_limiter.observe_response(resp.status, resp.headers)
                    if self.config.proof_replay_delay_ms > 0:
                        await asyncio.sleep(self.config.proof_replay_delay_ms / 1000)
                success = self._check_success(responses)
            except Exception as exc:
                success = False
                error = str(exc)
            finally:
                await context.destroy()
            duration = (time.perf_counter() - started) * 1000
            attempts.append(VerificationAttempt(i + 1, responses, success, duration, error))
        return attempts

    def _check_success(self, responses: list[ResponseRecord]) -> bool:
        if not responses:
            return False
        if len(responses) == 1:
            return responses[-1].ok
        baseline = responses[-2]
        mutated = responses[-1]
        if mutated.error:
            return False
        if baseline.status in {401, 403, 404} and 200 <= mutated.status < 300:
            return True
        if baseline.status != mutated.status and 200 <= mutated.status < 500:
            return True
        if mutated.status >= 500 and baseline.status < 500:
            return True
        if len(mutated.body_text) != len(baseline.body_text) and 200 <= mutated.status < 400:
            return True
        return False
