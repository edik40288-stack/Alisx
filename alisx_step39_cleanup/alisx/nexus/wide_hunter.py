from __future__ import annotations

from alisx.core.env_policy import lab_max_power_enabled

import asyncio
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any

try:
    from alisx.core.rate_control import wait_for_slot, backoff_after_response
except Exception:
    def wait_for_slot(*args, **kwargs): return None
    def backoff_after_response(*args, **kwargs): return None

from alisx.core.config import SafetyConfig
from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.analyzers.capabilities import sensitive_paths, classify_method, normalize_endpoint
from alisx.analyzers.noise import is_public_reference_only
from alisx.nexus.live_replay_core import LiveBrowserReplayer, clean_headers, _body_str as _live_body_str, _hash as _live_hash
from alisx.nexus.header_sanitizer import sanitize_headers
from alisx.nexus.request_template_store import get_template_store
from alisx.nexus.graphql_smart import is_safe_graphql_read, describe_graphql, collect_entity_values, replace_entity_values, operation_summary
from alisx.nexus.ai_orchestrator import ai_priority_delta, ai_should_skip_url
from alisx.nexus.organism_action_gate import permission_for
from alisx.core.active_request import ActiveRequest

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token"}
HOP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}
STATIC_NOISE = ("/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "/assets/", "/images/", "/fonts/", "/favicon")
PUBLIC_NOISE = ("countries", "currencies", "currency", "cointelegraph", "news", "locale", "language", "captcha", "health", "ping")
HIGH_VALUE = ("graphql", "kyc", "account", "wallet", "transaction", "balance", "affiliate", "profile", "user", "session", "security", "referral", "activity", "deposit", "withdraw", "mfa", "api")


@dataclass
class WideResult:
    verdict: str
    template: str
    endpoint: str
    method: str
    role: str
    priority: int
    reason: str
    expected: str = ""
    actual: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    source: str = ""


def _hash(v: Any) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()


def _preview(v: Any, limit: int = 1200) -> str:
    s = json.dumps(v, ensure_ascii=False, default=str, indent=2) if not isinstance(v, str) else v
    return s[:limit] + ("\n...<truncated>" if len(s) > limit else "")


def _is_noise(url: str) -> bool:
    u = url.lower()
    if any(x in u for x in STATIC_NOISE):
        return True
    if any(x in u for x in PUBLIC_NOISE) and not any(x in u for x in HIGH_VALUE):
        return True
    return False


def _score(e: RequestEnvelope) -> int:
    blob = (e.url + " " + json.dumps(e.body, default=str)[:2500] + " " + json.dumps(e.response_body, default=str)[:4000]).lower()
    score = 0
    for term in HIGH_VALUE:
        if term in blob:
            score += 16
    if UUID_RE.search(blob) or collect_entity_values(e.body, e.response_body):
        score += 15
    sp = sensitive_paths(e.response_body)
    if sp and not is_public_reference_only(sp):
        score += min(35, len(sp) * 5)
    if _is_noise(e.url):
        score -= 100
    if "validate" in blob:
        score -= 25
    if e.status and 200 <= int(e.status) < 300:
        score += 6
    if classify_method(e.method, e.body).value == "mutation":
        # Mutations are useful, but wide hunter only validates/reports them unless policy allows safe categories.
        score += 10
    return max(0, score)


def _headers(headers: dict[str, str], *, keep_auth: bool = True, bad_auth: bool = False) -> dict[str, str]:
    return sanitize_headers(headers, browser=False, keep_secrets=keep_auth, bad_auth=bad_auth)


def _body_str(body: Any) -> str | None:
    if body is None:
        return None
    if isinstance(body, str):
        return body
    return json.dumps(body, ensure_ascii=False, default=str)


def _parse_text(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return text[:250_000]


def _http_fetch(method: str, url: str, headers: dict[str, str], body: Any, timeout: int = 20) -> dict[str, Any]:
    from urllib.request import Request, urlopen
    from urllib.error import HTTPError
    active_req = ActiveRequest(method=method, url=url, headers=dict(headers), body=body, reason="wide_hunter")
    try:
        active_req.assert_valid()
    except Exception as exc:
        return {"status": None, "body": None, "body_hash": _hash(str(exc)), "sensitive_paths": [], "error": str(exc)[:600]}
    data = _body_str(body)
    raw = data.encode("utf-8") if data is not None else None
    h = dict(headers)
    if raw is not None and not any(k.lower() == "content-type" for k in h):
        h["Content-Type"] = "application/json"
    req = Request(url=url, data=raw, headers=h, method=method.upper())
    wait_for_slot(active_req.host, reason=active_req.reason)
    try:
        with urlopen(req, timeout=timeout) as resp:
            text = resp.read(500_000).decode("utf-8", errors="replace")
            parsed = _parse_text(text)
            backoff_after_response(active_req.host, resp.status, dict(resp.headers))
            return {"status": resp.status, "body": parsed, "body_hash": _hash(parsed), "sensitive_paths": sensitive_paths(parsed), "error": None}
    except HTTPError as e:
        try:
            text = e.read(250_000).decode("utf-8", errors="replace")
            parsed = _parse_text(text)
        except Exception:
            parsed = ""
        backoff_after_response(active_req.host, e.code, dict(e.headers))
        return {"status": e.code, "body": parsed, "body_hash": _hash(parsed), "sensitive_paths": sensitive_paths(parsed), "error": None}
    except Exception as e:
        return {"status": None, "body": None, "body_hash": _hash(str(e)), "sensitive_paths": [], "error": str(e)[:600]}


class CDPFetcher:
    def __init__(self, attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.attacker_cdp = attacker_cdp
        self.victim_cdp = victim_cdp
        self._replayer: LiveBrowserReplayer | None = None
        self._replayer_started = False
        self._dead_context_count = 0
        self._template_store = get_template_store(os.getenv("ALISX_INPUT_DIR", "data/input"))

    async def _ensure_replayer(self) -> LiveBrowserReplayer | None:
        if not (self.attacker_cdp or self.victim_cdp):
            return None
        if self._replayer and self._replayer_started:
            return self._replayer
        self._replayer = LiveBrowserReplayer(self.attacker_cdp, self.victim_cdp)
        await self._replayer.__aenter__()
        self._replayer_started = True
        return self._replayer

    async def reset(self) -> None:
        if self._replayer and self._replayer_started:
            try:
                await self._replayer.__aexit__(None, None, None)
            except Exception:
                pass
        self._replayer = None
        self._replayer_started = False

    async def close(self) -> None:
        await self.reset()

    def _looks_dead_context(self, err: str) -> bool:
        low = (err or "").lower()
        return any(x in low for x in ("targetclosed", "target page", "browser has been closed", "context or browser has been closed", "page closed"))

    def _looks_auth_failure(self, resp: dict[str, Any]) -> bool:
        status = resp.get("status")
        if status not in {401, 403}:
            return False
        try:
            txt = json.dumps(resp.get("body"), default=str).lower()
        except Exception:
            txt = str(resp.get("body", "")).lower()
        return any(x in txt for x in ("invalid token", "token expired", "unauthorized", "jwt", "invalid signature"))

    async def _request_first(self, role: Role, method: str, url: str, headers: dict[str, str], body: Any) -> dict[str, Any] | None:
        if os.getenv("ALISX_REQUEST_FIRST_REPLAY", "true").strip().lower() not in {"1", "true", "yes", "on"}:
            return None
        timeout = max(3, int(os.getenv("ALISX_REQUEST_FIRST_TIMEOUT_SEC", "12")))
        attempts: list[tuple[str, dict[str, str]]] = [("captured_headers", sanitize_headers(headers, browser=False, keep_secrets=True))]
        for tmpl in self._template_store.candidates(role, url, method):
            attempts.append((f"template:{Path(tmpl.source).name}", self._template_store.merge_headers(headers, tmpl)))
        last_auth_failure: dict[str, Any] | None = None
        seen = set()
        for idx, (label, h) in enumerate(attempts[: max(1, int(os.getenv("ALISX_REQUEST_FIRST_MAX_ATTEMPTS", "9")))]):
            sig = tuple(sorted((k.lower(), v[:40]) for k, v in h.items()))
            if sig in seen:
                continue
            seen.add(sig)
            resp = _http_fetch(method, url, h, body, timeout=timeout)
            resp["engine"] = "request_first"
            resp["request_first_source"] = label
            resp["request_first_attempt"] = idx + 1
            if resp.get("status") is not None and not self._looks_auth_failure(resp):
                return resp
            if self._looks_auth_failure(resp):
                last_auth_failure = resp
                continue
            # Network/transport failure should fall through to live replay.
            if resp.get("status") is None:
                continue
            return resp
        return last_auth_failure

    async def fetch(self, role: Role, method: str, url: str, headers: dict[str, str], body: Any, *, credentials: str = "include") -> dict[str, Any]:
        # Request-first professional replay: use captured live auth material before touching browser state.
        auth_mode = "keep" if credentials == "include" else "omit"
        if auth_mode == "keep":
            req_first = await self._request_first(role, method, url, headers, body)
            if req_first and (req_first.get("status") is not None and not self._looks_auth_failure(req_first)):
                return req_first
        cdp = self.attacker_cdp if role == Role.ATTACKER else self.victim_cdp if role == Role.VICTIM else None
        if not cdp:
            return _http_fetch(method, url, clean_headers(headers, auth=auth_mode, browser=False), body)
        for attempt in range(2):
            try:
                replay = await self._ensure_replayer()
                if not replay:
                    break
                timeout = max(5, int(os.getenv("ALISX_CDP_FETCH_TIMEOUT_SEC", os.getenv("ALISX_TASK_RUNNER_FETCH_TIMEOUT_SEC", "45"))))
                res = await asyncio.wait_for(replay.fetch(role, method, url, headers, body, auth_mode=auth_mode, credentials=credentials), timeout=timeout)
                d = res.as_dict()
                if d.get("status") is None and self._looks_dead_context(str(d.get("error") or "")) and attempt == 0:
                    self._dead_context_count += 1
                    await self.reset()
                    continue
                d.setdefault("replay_attempt", attempt + 1)
                return d
            except Exception as e:
                err = str(e)[:1000]
                if self._looks_dead_context(err) and attempt == 0:
                    self._dead_context_count += 1
                    await self.reset()
                    continue
                return {"status": None, "body": None, "body_hash": _hash(err), "sensitive_paths": [], "error": err, "engine": "cdp_fetcher:error", "replay_attempt": attempt + 1}
        return {"status": None, "body": None, "body_hash": _hash("cdp_reconnect_failed"), "sensitive_paths": [], "error": "cdp_reconnect_failed", "engine": "cdp_fetcher:failed"}


def _ids_by_role(envs: list[RequestEnvelope]) -> dict[Role, set[str]]:
    ids = {Role.ATTACKER: set(), Role.VICTIM: set()}
    for e in envs:
        if e.role not in ids:
            continue
        ids[e.role].update(collect_entity_values(e.url, e.body, e.response_body))
    return ids


def _replace_ids(value: Any, src: set[str], dst: set[str]) -> tuple[Any, bool]:
    new_value, changed, _repls = replace_entity_values(value, src, dst, max_replacements=8)
    return new_value, changed


def _has_private_200(resp: dict[str, Any]) -> bool:
    return resp.get("status") == 200 and bool(resp.get("sensitive_paths")) and not is_public_reference_only(resp.get("sensitive_paths") or [])


class WideHunter:
    """Wide safe proof orchestrator.

    This is not a destructive exploit engine. It fans out across high-value targets,
    validates replay first, then runs safe proof templates: auth_diff, bad_auth,
    cross-user read replay, GraphQL read boundary, and mutation-risk classification.
    """

    def __init__(self, input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports", top: int = 80, min_score: int = 25, attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.input_dir = Path(input_dir)
        self.report_dir = Path(report_dir)
        self.top = top
        self.min_score = min_score
        self.cfg = SafetyConfig.from_env()
        self.permission = permission_for("wide_hunter", self.report_dir)
        self.max_elapsed_sec = int(self.permission.get("max_elapsed_sec") or os.getenv("ALISX_WIDE_HUNTER_MAX_SEC", "360"))
        gated_top = int(self.permission.get("max_targets") or 0)
        if gated_top > 0:
            self.top = min(self.top, gated_top)
        self.fetcher = CDPFetcher(attacker_cdp, victim_cdp)
        self.report_dir.mkdir(parents=True, exist_ok=True)

    async def arun(self) -> list[WideResult]:
        if not self.cfg.authorized_testing and not lab_max_power_enabled():
            results = [WideResult("SKIPPED", "safety", "", "", "unknown", 0, "ALISX_AUTHORIZED_TESTING=false")]
            self._write(results)
            return results
        if self.permission.get("permission") in {"SKIP", "DENY", "GUIDED_ONLY"} and not lab_max_power_enabled():
            results = [WideResult("SKIPPED", "organism_action_gate", "", "", "unknown", 0, str(self.permission.get("reason") or "no permission"), evidence={"permission": self.permission})]
            self._write(results)
            return results
        started = time.time()
        envs = [e for e in load_dir(self.input_dir) if e.role in {Role.ATTACKER, Role.VICTIM} and not _is_noise(e.url) and not ai_should_skip_url(e.url, self.report_dir)]
        ids = _ids_by_role(envs)
        candidates = self._target_queue(envs)
        results: list[WideResult] = []
        no_new_signal_window = 0
        last_signal_count = 0
        for e in candidates:
            if self.max_elapsed_sec and time.time() - started > self.max_elapsed_sec and not lab_max_power_enabled():
                results.append(WideResult("SKIPPED", "organism_action_gate_timeout", e.url, e.method, e.role.value, 0, f"wide_hunter returned control after {self.max_elapsed_sec}s", evidence={"permission": self.permission}, source=e.source))
                break
            before = len([r for r in results if r.verdict in {"SUSPECT", "CONFIRMED_ACCESS_PROOF", "SAFE_BOUNDARY_READY", "DETERMINISTIC_PROOF_READY"}])
            results.extend(await self._verify_one(e, ids))
            after = len([r for r in results if r.verdict in {"SUSPECT", "CONFIRMED_ACCESS_PROOF", "SAFE_BOUNDARY_READY", "DETERMINISTIC_PROOF_READY"}])
            if after <= before:
                no_new_signal_window += 1
            else:
                no_new_signal_window = 0
            if no_new_signal_window >= int(os.getenv("ALISX_WIDE_NO_NEW_SIGNAL_WINDOW", "12")) and not lab_max_power_enabled():
                results.append(WideResult("SKIPPED", "organism_action_gate_no_new_signal", e.url, e.method, e.role.value, 0, "wide_hunter returned control after repeated low-yield checks", evidence={"permission": self.permission, "window": no_new_signal_window}, source=e.source))
                break
            if len(results) >= max(self.top * 3, 50):
                break
            # respectful throttle
            await asyncio.sleep(max(0.0, self.cfg.rate_limit_ms / 1000.0))
        self._write(results)
        return results

    def run(self) -> list[WideResult]:
        return asyncio.run(self.arun())

    def _target_queue(self, envs: list[RequestEnvelope]) -> list[RequestEnvelope]:
        seen: set[str] = set()
        out: list[RequestEnvelope] = []
        for e in sorted(envs, key=lambda x: _score(x) + ai_priority_delta(x.url, x.body, x.response_body, self.report_dir), reverse=True):
            effective_score = _score(e) + ai_priority_delta(e.url, e.body, e.response_body, self.report_dir)
            if effective_score < self.min_score:
                continue
            key = f"{e.role.value}:{e.method}:{normalize_endpoint(e.url)}:{_hash(e.body)}"
            if key in seen:
                continue
            seen.add(key)
            out.append(e)
            if len(out) >= self.top:
                break
        return out

    async def _verify_one(self, e: RequestEnvelope, ids: dict[Role, set[str]]) -> list[WideResult]:
        results: list[WideResult] = []
        priority = max(0, _score(e) + ai_priority_delta(e.url, e.body, e.response_body, self.report_dir))
        method_class = classify_method(e.method, e.body).value
        # validation-first: original must replay reasonably before any proof check.
        original = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=True), e.body, credentials="include")
        if e.status and original.get("status") != e.status:
            results.append(WideResult("REPLAY_FAILED", "validation", e.url, e.method, e.role.value, priority, f"original replay status {original.get('status')} != captured {e.status}", expected=str(e.status), actual=str(original.get("status")), evidence={"error": original.get("error"), "body_preview": _preview(original.get("body"))}, source=e.source))
            return results
        results.append(WideResult("CHECKED", "validation", e.url, e.method, e.role.value, priority, "original replay validated", expected=str(e.status), actual=str(original.get("status")), evidence={"sensitive_paths": original.get("sensitive_paths", [])[:20]}, source=e.source))

        # Auth boundary. No cookies/authorization should not return the same private response.
        anon = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=False), e.body, credentials="omit")
        bad = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=True, bad_auth=True), e.body, credentials="omit")
        if _has_private_200(anon) and anon.get("body_hash") == original.get("body_hash"):
            results.append(WideResult("CONFIRMED_ACCESS_PROOF", "auth_diff_anon", e.url, e.method, e.role.value, priority, "anonymous response matched authenticated private body", expected="401/403/sanitized", actual="200 private body", evidence={"sensitive_paths": anon.get("sensitive_paths", [])[:20], "body_preview": _preview(anon.get("body"))}, source=e.source))
        elif _has_private_200(bad) and bad.get("body_hash") == original.get("body_hash"):
            results.append(WideResult("CONFIRMED_ACCESS_PROOF", "auth_diff_bad_auth", e.url, e.method, e.role.value, priority, "bad token response matched authenticated private body", expected="401/403/sanitized", actual="200 private body", evidence={"sensitive_paths": bad.get("sensitive_paths", [])[:20], "body_preview": _preview(bad.get("body"))}, source=e.source))
        else:
            results.append(WideResult("PROTECTED", "auth_diff", e.url, e.method, e.role.value, priority, "anonymous/bad_auth did not match authenticated private response", expected="deny/sanitize", actual=f"anon={anon.get('status')} bad={bad.get('status')}", evidence={"anon_status": anon.get("status"), "bad_status": bad.get("status")}, source=e.source))

        # Cross-user read proof only for safe reads and GraphQL queries (not mutations).
        if method_class != "mutation" or (e.method.upper() == "POST" and "query" in json.dumps(e.body, default=str).lower() and "mutation" not in json.dumps(e.body, default=str).lower()):
            src = ids.get(e.role, set())
            dst_role = Role.VICTIM if e.role == Role.ATTACKER else Role.ATTACKER
            dst = ids.get(dst_role, set())
            new_url, u_changed = _replace_ids(e.url, src, dst)
            new_body, b_changed = _replace_ids(e.body, src, dst)
            if u_changed or b_changed:
                cross_role = e.role
                cross = await self.fetcher.fetch(cross_role, e.method, new_url, _headers(e.headers, keep_auth=True), new_body, credentials="include")
                if _has_private_200(cross) and cross.get("body_hash") != original.get("body_hash"):
                    results.append(WideResult("SUSPECT", "cross_user_read", new_url, e.method, e.role.value, priority, f"{e.role.value} received private-looking body after replacing IDs with {dst_role.value} identifiers", expected="403/404/sanitized", actual="200 private-looking body", evidence={"sensitive_paths": cross.get("sensitive_paths", [])[:20], "body_preview": _preview(cross.get("body")), "mutated_from": e.url}, source=e.source))
                else:
                    results.append(WideResult("PROTECTED", "cross_user_read", new_url, e.method, e.role.value, priority, "cross-user identifier replay did not expose private different body", expected="deny/sanitize", actual=f"status={cross.get('status')}", evidence={"changed_url": u_changed, "changed_body": b_changed}, source=e.source))
            else:
                results.append(WideResult("SKIPPED", "cross_user_read", e.url, e.method, e.role.value, priority, "no role-owned identifiers to swap in this request", source=e.source))
        else:
            if not lab_max_power_enabled():
                results.append(WideResult("SKIPPED", "mutation_safety", e.url, e.method, e.role.value, priority, "mutation endpoint requires dedicated before/after sandbox; not executed by wide hunter", source=e.source))
            else:
                live = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=True), e.body, credentials="include")
                results.append(WideResult("CHECKED", "mutation_safety_bypassed_by_lab_max_power", e.url, e.method, e.role.value, priority, "mutation endpoint executed because ALISX_LAB_MAX_POWER=true", expected="lab execution", actual=f"status={live.get('status')}", evidence={"response": live}, source=e.source))
        return results

    def _write(self, results: list[WideResult]) -> None:
        data = [asdict(r) for r in results]
        (self.report_dir / "WIDE_HUNTER_MATRIX.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        counts: dict[str, int] = {}
        for r in results:
            counts[r.verdict] = counts.get(r.verdict, 0) + 1
        lines = ["# ALIS X — Wide Hunter Matrix", "", "Wide orchestrator runs validation-first proof checks across all high-value targets.", "", "## Summary"]
        for k, v in sorted(counts.items()):
            lines.append(f"- **{k}**: {v}")
        lines.append("")
        for i, r in enumerate(sorted(results, key=lambda x: (0 if x.verdict.startswith("CONFIRMED") else 1 if x.verdict == "SUSPECT" else 2, -x.priority)), 1):
            lines += [
                f"## {i}. {r.verdict} — {r.template}",
                f"- priority: **{r.priority}**",
                f"- endpoint: `{r.method} {r.endpoint}`",
                f"- role: `{r.role}`",
                f"- reason: {r.reason}",
            ]
            if r.expected or r.actual:
                lines.append(f"- expected: `{r.expected or '-'}`")
                lines.append(f"- actual: `{r.actual or '-'}`")
            sp = r.evidence.get("sensitive_paths") if isinstance(r.evidence, dict) else None
            if sp:
                lines.append(f"- sensitive paths: `{', '.join(sp[:12])}`")
            if r.evidence.get("body_preview"):
                lines.append("- preview:")
                lines.append("```json")
                lines.append(str(r.evidence.get("body_preview"))[:1600])
                lines.append("```")
            lines.append(f"- source: `{r.source}`")
            lines.append("")
        (self.report_dir / "WIDE_HUNTER_MATRIX.md").write_text("\n".join(lines), encoding="utf-8")


def run_wide_hunter(input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports", top: int = 80, min_score: int = 25, attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[WideResult]:
    return WideHunter(input_dir=input_dir, report_dir=report_dir, top=top, min_score=min_score, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp).run()
