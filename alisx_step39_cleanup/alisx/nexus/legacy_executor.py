from __future__ import annotations

from alisx.core.env_policy import lab_max_power_enabled

import asyncio
import hashlib
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from alisx.analyzers.capabilities import classify_method, normalize_endpoint, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only
from alisx.core.config import SafetyConfig
from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.nexus.wide_hunter import CDPFetcher
from alisx.nexus.attack_catalog import build_hpp_url, introspection_body, module_specs, signals_for_request
from alisx.nexus.graphql_smart import is_safe_graphql_read, collect_entity_values, replace_entity_values, describe_graphql, graphql_fingerprint
from alisx.nexus.proof_hardening import redact_obj, redact_text, strip_secret_headers, is_noise_url, high_value_filter_enabled, is_strong_cross_role_proof, semantic_owner_diff
from alisx.nexus.ai_orchestrator import ai_priority_delta, ai_should_skip_url
from alisx.nexus.header_sanitizer import sanitize_headers
from alisx.nexus.boundary_action_model import is_hard_boundary_action, classify_boundary_action
from alisx.core.runtime_matrix import allow_legacy_destructive, classify_request, is_blocked_classification

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token"}
HOP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}
STATIC_NOISE = ("/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "/assets/", "/images/", "/fonts/", "/favicon")
PUBLIC_NOISE = ("countries", "currencies", "currency", "cointelegraph", "news", "locale", "language", "captcha", "health", "ping")
HIGH_VALUE = ("graphql", "kyc", "account", "wallet", "transaction", "balance", "affiliate", "profile", "user", "session", "security", "referral", "activity", "deposit", "withdraw", "mfa", "api", "pnl", "settings")
SAFE_MUTATION_KEYS = {"slug", "nickname", "displayName", "display_name", "name", "bio", "search", "query", "filter", "language", "theme", "timezone", "preferences"}
CLIENT_TRUST_KEYS = {"role", "isAdmin", "admin", "verified", "isVerified", "status", "ownerId", "userId", "accountId", "commissionPlanId", "feeGroupId", "kycStatus"}


def _hash(v: Any) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()


def _preview(v: Any, limit: int = 1800) -> str:
    s = json.dumps(v, ensure_ascii=False, default=str, indent=2) if not isinstance(v, str) else str(v)
    return s[:limit] + ("\n...<truncated>" if len(s) > limit else "")


def _is_noise(url: str) -> bool:
    return is_noise_url(url)


def _score(e: RequestEnvelope) -> int:
    blob = (e.url + " " + json.dumps(e.body, default=str)[:3000] + " " + json.dumps(e.response_body, default=str)[:5000]).lower()
    score = 0
    for term in HIGH_VALUE:
        if term in blob:
            score += 15
    if UUID_RE.search(blob):
        score += 18
    sp = sensitive_paths(e.response_body)
    if sp and not is_public_reference_only(sp):
        score += min(45, len(sp) * 6)
    if e.status and 200 <= int(e.status) < 300:
        score += 8
    if classify_method(e.method, e.body).value == "mutation":
        score += 12
    if _is_noise(e.url):
        score -= 120
    if "validate" in blob:
        score -= 25
    return max(0, score)


def _headers(headers: dict[str, str], *, keep_auth: bool = True, bad_auth: bool = False) -> dict[str, str]:
    # Single sanitizer for generated proof cases and executor-side probes.
    # Secrets may be kept for authorized empty test accounts; pseudo/hop-by-hop
    # headers are never replayed because urllib/browser stacks reject them.
    return sanitize_headers(headers, browser=False, keep_secrets=keep_auth, bad_auth=bad_auth)


def _ids_by_role(envs: list[RequestEnvelope]) -> dict[Role, set[str]]:
    ids = {Role.ATTACKER: set(), Role.VICTIM: set()}
    for e in envs:
        if e.role not in ids:
            continue
        ids[e.role].update(collect_entity_values(e.url, e.body, e.response_body))
    return ids


def _replace_ids(value: Any, src: set[str], dst: set[str]) -> tuple[Any, bool]:
    new_value, changed, _ = replace_entity_values(value, src, dst)
    return new_value, changed


def _has_private_200(resp: dict[str, Any]) -> bool:
    return resp.get("status") == 200 and bool(resp.get("sensitive_paths")) and not is_public_reference_only(resp.get("sensitive_paths") or [])


def _private_signal(resp: dict[str, Any]) -> int:
    """Score how much a response looks like non-public account/business data."""
    score = 0
    status = resp.get("status")
    if status == 200:
        score += 15
    paths = resp.get("sensitive_paths") or []
    if paths and not is_public_reference_only(paths):
        score += min(55, len(paths) * 7)
    body_text = json.dumps(resp.get("body"), default=str).lower()[:20000]
    for term in ("user_id", "userid", "accountid", "wallet", "kyc", "mfa", "email", "balance", "transaction", "affiliate", "commission", "pnl", "api_key", "session"):
        if term in body_text:
            score += 6
    if UUID_RE.search(body_text):
        score += 8
    return score


def _semantic_delta(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """Small but useful semantic diff used to avoid manual eyeballing."""
    ah, bh = a.get("body_hash"), b.get("body_hash")
    ap, bp = set(a.get("sensitive_paths") or []), set(b.get("sensitive_paths") or [])
    return {
        "status_a": a.get("status"),
        "status_b": b.get("status"),
        "same_status": a.get("status") == b.get("status"),
        "same_body_hash": ah == bh,
        "private_score_a": _private_signal(a),
        "private_score_b": _private_signal(b),
        "new_sensitive_paths": sorted(list(bp - ap))[:40],
        "lost_sensitive_paths": sorted(list(ap - bp))[:40],
        "body_hash_a": ah,
        "body_hash_b": bh,
    }


def _aggression_level() -> int:
    try:
        return max(0, min(6, int(os.getenv("ALISX_AGGRESSION_LEVEL", "4"))))
    except Exception:
        return 4


def _is_dangerous(e: RequestEnvelope) -> bool:
    # Action-aware boundary: high-value words are not dangerous by themselves.
    # Stop only when the next action is the final door.
    return is_hard_boundary_action(e.url, e.method, e.body)


def _is_graphql_query(e: RequestEnvelope) -> bool:
    return e.method.upper() == "POST" and is_safe_graphql_read(e.body)


def _safe_query_variants(url: str, limit: int = 4) -> list[str]:
    """Build low-impact query variants that often reveal parser/state issues without destructive action."""
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
    try:
        p = urlparse(url)
        q = parse_qsl(p.query, keep_blank_values=True)
    except Exception:
        return []
    variants: list[str] = []
    if not q:
        # marker-only cache/parser check; intentionally no private ID guessing.
        variants.append(url + ("&" if "?" in url else "?") + "alis_probe=1")
        return variants[:limit]
    for idx, (k, v) in enumerate(q):
        lv = str(v).lower()
        q2 = list(q)
        if lv in {"true", "false"}:
            q2[idx] = (k, "false" if lv == "true" else "true")
        elif str(v).isdigit():
            q2[idx] = (k, str(v))  # duplicate same numeric value below rather than incrementing
        else:
            q2[idx] = (k, v)
        q3 = q2 + [(k, v)]
        variants.append(urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(q3, doseq=True), p.fragment)))
        if len(variants) >= limit:
            break
    return list(dict.fromkeys(variants))[:limit]


def _body_with_client_trust_probe(body: Any) -> tuple[Any, bool]:
    if not isinstance(body, dict):
        return body, False
    out = dict(body)
    changed = False
    for k in CLIENT_TRUST_KEYS:
        if k not in out:
            # inert-looking values: used for server-side rejection testing, not privilege use.
            if k.lower().endswith("id"):
                out[k] = "00000000-0000-0000-0000-000000000000"
            elif "admin" in k.lower() or "verified" in k.lower():
                out[k] = False
            else:
                out[k] = "ALIS_PROBE_SHOULD_BE_REJECTED"
            changed = True
    return out, changed


@dataclass
class AutoProof:
    verdict: str
    template: str
    endpoint: str
    method: str
    role: str
    priority: int
    reason: str
    expected: str
    actual: str
    source: str
    case_dir: str = ""
    command: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


class ProofWriter:
    def __init__(self, proofs_dir: str | Path = "data/proofs"):
        self.proofs_dir = Path(proofs_dir)
        self.proofs_dir.mkdir(parents=True, exist_ok=True)
        (self.proofs_dir / "tools").mkdir(parents=True, exist_ok=True)
        self._write_replay_tool()

    def _write_replay_tool(self) -> None:
        tool = self.proofs_dir / "tools" / "replay_proof.py"
        tool.write_text('from __future__ import annotations\nimport argparse, asyncio, json, hashlib, os, re, time\nfrom pathlib import Path\nfrom typing import Any\n\nPSEUDO_HEADERS = {":authority", ":method", ":path", ":scheme", ":protocol", ":status"}\nHOP_BY_HOP_HEADERS = {\n    "host", "content-length", "connection", "proxy-connection", "keep-alive",\n    "transfer-encoding", "te", "trailer", "upgrade", "accept-encoding",\n}\nBROWSER_CONTROLLED_HEADERS = {\n    "cookie", "set-cookie", "user-agent", "origin", "referer", "priority",\n    "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",\n    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-full-version-list",\n}\nINVALID_HEADER_RE = re.compile(r"[^!#$%&\'*+.^_`|~0-9A-Za-z-]")\n\n\ndef _hash(v: Any) -> str:\n    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()\n\n\ndef _body_str(body: Any) -> str | None:\n    if body is None:\n        return None\n    if isinstance(body, str):\n        return body\n    return json.dumps(body, ensure_ascii=False, default=str)\n\n\ndef _clean_headers(headers: dict[str, Any] | None, *, engine: str) -> dict[str, str]:\n    out: dict[str, str] = {}\n    for k, v in (headers or {}).items():\n        if k is None or v is None:\n            continue\n        name = str(k).strip()\n        if not name:\n            continue\n        lk = name.lower()\n        if lk in PSEUDO_HEADERS or lk.startswith(":"):\n            continue\n        if lk in HOP_BY_HOP_HEADERS:\n            continue\n        if INVALID_HEADER_RE.search(name):\n            continue\n        if engine == "browser" and (lk in BROWSER_CONTROLLED_HEADERS or lk.startswith("sec-") or lk.startswith("proxy-")):\n            continue\n        out[name] = str(v)\n    return out\n\n\ndef _result_record(step_name: str, engine: str, status: int | None, body: Any, error: str | None = None) -> dict[str, Any]:\n    return {\n        "step": step_name,\n        "engine": engine,\n        "status": status,\n        "ok": bool(status is not None and 200 <= int(status) < 400),\n        "body_hash": _hash(body),\n        "error": error,\n        "body_preview": (json.dumps(body, ensure_ascii=False, default=str) if not isinstance(body, str) else body)[:4000],\n    }\n\n\ndef _http_replay_sync(step: dict[str, Any]) -> dict[str, Any]:\n    import urllib.error\n    import urllib.request\n    method = step.get("method", "GET").upper()\n    body = _body_str(step.get("body"))\n    headers = _clean_headers(step.get("headers", {}), engine="http")\n    timeout = float(os.getenv("ALISX_PROOF_STEP_TIMEOUT_SEC", "30"))\n    data = None if method in {"GET", "HEAD"} or body is None else body.encode("utf-8")\n    req = urllib.request.Request(step["url"], data=data, headers=headers, method=method)\n    try:\n        with urllib.request.urlopen(req, timeout=timeout) as r:\n            raw = r.read(2_000_000)\n            status = getattr(r, "status", None) or r.getcode()\n    except urllib.error.HTTPError as e:\n        raw = e.read(2_000_000)\n        status = e.code\n    text = raw.decode("utf-8", errors="replace")\n    try:\n        parsed = json.loads(text)\n    except Exception:\n        parsed = text\n    return _result_record(step.get("name", "step"), "urllib", status, parsed)\n\n\nasync def _http_replay(step: dict[str, Any]) -> dict[str, Any]:\n    return await asyncio.to_thread(_http_replay_sync, step)\n\n\nasync def _browser_replay(step: dict[str, Any], cdp: str) -> dict[str, Any]:\n    from playwright.async_api import async_playwright\n    method = step.get("method", "GET").upper()\n    payload = {\n        "url": step["url"],\n        "method": method,\n        "headers": _clean_headers(step.get("headers", {}), engine="browser"),\n        "body": _body_str(step.get("body")),\n        "credentials": step.get("credentials", "include"),\n    }\n    timeout = float(os.getenv("ALISX_PROOF_STEP_TIMEOUT_SEC", "30"))\n    async with async_playwright() as p:\n        browser = await asyncio.wait_for(p.chromium.connect_over_cdp(cdp), timeout=timeout)\n        ctx = browser.contexts[0] if browser.contexts else await browser.new_context()\n        page = ctx.pages[0] if ctx.pages else await ctx.new_page()\n        result = await asyncio.wait_for(page.evaluate("""async (p) => {\n            const opts = {method:p.method, headers:p.headers || {}, credentials:p.credentials || \'include\'};\n            if (p.body !== null && p.body !== undefined && ![\'GET\',\'HEAD\'].includes(p.method)) opts.body = p.body;\n            const r = await fetch(p.url, opts);\n            const text = await r.text();\n            let body = text;\n            try { body = JSON.parse(text); } catch(e) {}\n            return {status:r.status, ok:r.ok, body};\n        }""", payload), timeout=timeout)\n        return _result_record(step.get("name", "step"), "browser_fetch", result.get("status"), result.get("body"))\n\n\nasync def _run_step(step: dict[str, Any], *, cdp: str) -> dict[str, Any]:\n    order = [x.strip().lower() for x in os.getenv("ALISX_PROOF_REPLAY_ORDER", "http,browser").split(",") if x.strip()]\n    last_error = None\n    attempts = []\n    for engine in order:\n        started = time.time()\n        try:\n            if engine in {"http", "httpx", "raw", "urllib"}:\n                res = await _http_replay(step)\n            elif engine in {"browser", "fetch", "browser_fetch"}:\n                res = await _browser_replay(step, cdp)\n            else:\n                continue\n            res["elapsed_ms"] = int((time.time() - started) * 1000)\n            res["attempts"] = attempts\n            return res\n        except Exception as exc:\n            last_error = f"{type(exc).__name__}: {exc}"\n            attempts.append({"engine": engine, "error": last_error, "elapsed_ms": int((time.time() - started) * 1000)})\n    res = _result_record(step.get("name", "step"), "failed", None, "", last_error or "no replay engine succeeded")\n    res["attempts"] = attempts\n    return res\n\n\nasync def main() -> None:\n    ap = argparse.ArgumentParser("replay_proof")\n    ap.add_argument("case")\n    ap.add_argument("--attacker-cdp", default="http://127.0.0.1:9222")\n    ap.add_argument("--victim-cdp", default="http://127.0.0.1:9333")\n    args = ap.parse_args()\n    case_path = Path(args.case)\n    case = json.loads(case_path.read_text(encoding="utf-8"))\n    role = case.get("role")\n    cdp = args.attacker_cdp if role == "attacker" else args.victim_cdp\n    results = []\n    for step in case.get("steps", []):\n        res = await _run_step(step, cdp=cdp)\n        print("---", res.get("step"), f"[{res.get(\'engine\')}]")\n        print("status:", res.get("status"), "ok:", res.get("ok"), "error:", res.get("error"))\n        print("body_hash:", res.get("body_hash"))\n        if res.get("attempts"):\n            print("attempts:", json.dumps(res.get("attempts"), ensure_ascii=False)[:2000])\n        print(str(res.get("body_preview", ""))[:2000])\n        results.append(res)\n    case_path.with_name("PROOF_RESULT.json").write_text(json.dumps({"results": results}, indent=2, ensure_ascii=False), encoding="utf-8")\n    failed = [r for r in results if r.get("status") is None and r.get("error")]\n    if failed:\n        raise SystemExit(2)\n\n\nif __name__ == "__main__":\n    asyncio.run(main())\n', encoding="utf-8")

    def write_case(self, proof: AutoProof, steps: list[dict[str, Any]]) -> AutoProof:
        safe_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", f"{proof.verdict}_{proof.template}_{normalize_endpoint(proof.endpoint)[:80]}").strip("_")[:120]
        case_id = hashlib.sha1(f"{proof.template}:{proof.method}:{proof.endpoint}:{proof.role}:{time.time()}".encode()).hexdigest()[:8]
        case_dir = self.proofs_dir / (case_id + "_" + safe_name)
        case_dir.mkdir(parents=True, exist_ok=True)
        redacted_steps = []
        for s in steps:
            # Keep full proof material for authorized empty test accounts.
            # The replay tool strips only transport-impossible headers at execution time.
            hs = dict(s.get("headers", {}) or {})
            redacted_steps.append({**s, "headers": hs})
        case = {
            "verdict": proof.verdict,
            "template": proof.template,
            "endpoint": proof.endpoint,
            "method": proof.method,
            "role": proof.role,
            "expected": proof.expected,
            "actual": proof.actual,
            "reason": proof.reason,
            "steps": redacted_steps,
        }
        (case_dir / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        (case_dir / "evidence.json").write_text(json.dumps(redact_obj(proof.evidence), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        cmd = f'powershell -ExecutionPolicy Bypass -File "{case_dir / "run_proof.ps1"}"'
        (case_dir / "run_proof.ps1").write_text(
            f'$ErrorActionPreference = "Stop"\npython "{self.proofs_dir / "tools" / "replay_proof.py"}" "{case_dir / "case.json"}" --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333\n',
            encoding="utf-8",
        )
        md = [
            f"# {proof.verdict} — {proof.template}", "",
            f"- endpoint: `{proof.method} {proof.endpoint}`",
            f"- role: `{proof.role}`",
            f"- expected: `{proof.expected}`",
            f"- actual: `{proof.actual}`",
            f"- reason: {proof.reason}", "",
            "## Run this to manually verify", "",
            "```powershell", cmd, "```", "",
            "## Evidence preview", "",
            "```json", redact_text(_preview(redact_obj(proof.evidence), 2200)), "```", "",
        ]
        (case_dir / "report.md").write_text("\n".join(md), encoding="utf-8")
        proof.case_dir = str(case_dir)
        proof.command = cmd
        return proof

    def write_index(self, proofs: list[AutoProof]) -> None:
        counts: dict[str, int] = {}
        for p in proofs:
            counts[p.verdict] = counts.get(p.verdict, 0) + 1
        lines = ["# ALIS X — Auto Attack Proof Index", "", "This index is generated by the validation-first auto executor.", "", "## Summary"]
        for k, v in sorted(counts.items()):
            lines.append(f"- **{k}**: {v}")
        lines.append("")
        for i, p in enumerate(sorted(proofs, key=lambda x: (0 if x.verdict.startswith("CONFIRMED") else 1 if x.verdict == "SUSPECT" else 2, -x.priority)), 1):
            lines += [
                f"## {i}. {p.verdict} — {p.template}",
                f"- endpoint: `{p.method} {p.endpoint}`",
                f"- priority: **{p.priority}**",
                f"- reason: {p.reason}",
            ]
            if p.command:
                lines += ["- verify command:", "```powershell", p.command, "```"]
            if p.case_dir:
                lines.append(f"- files: `{p.case_dir}`")
            lines.append("")
        (self.proofs_dir / "PROOF_INDEX.md").write_text("\n".join(lines), encoding="utf-8")
        (self.proofs_dir / "PROOF_INDEX.json").write_text(json.dumps([asdict(p) for p in proofs], indent=2, ensure_ascii=False), encoding="utf-8")


class NexusExecutor:
    """Validation-first auto executor for NEXUS hypotheses/captured targets.

    It automatically fans out across high-value captured requests and performs only
    bounded proof checks: original replay validation, anonymous/bad-auth boundary,
    attacker-victim read substitution, GraphQL read boundary, and guarded safe-body
    probes. Destructive/financial mutations are blocked by default.
    """

    def __init__(self, input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 80, min_score: int = 25, attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.input_dir = Path(input_dir)
        self.report_dir = Path(report_dir)
        self.proofs_dir = Path(proofs_dir)
        self.top = top
        self.min_score = min_score
        self.cfg = SafetyConfig.from_env()
        self.fetcher = CDPFetcher(attacker_cdp, victim_cdp)
        self.writer = ProofWriter(self.proofs_dir)
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> list[AutoProof]:
        return asyncio.run(self.arun())

    async def arun(self) -> list[AutoProof]:
        if not self.cfg.authorized_testing and not lab_max_power_enabled():
            proofs = [AutoProof("SKIPPED", "safety", "", "", "unknown", 0, "ALISX_AUTHORIZED_TESTING=false", "authorized testing enabled", "disabled", "")]
            self.writer.write_index(proofs)
            return proofs
        envs = [e for e in load_dir(self.input_dir) if e.role in {Role.ATTACKER, Role.VICTIM} and not _is_noise(e.url) and not ai_should_skip_url(e.url, self.report_dir)]
        ids = _ids_by_role(envs)
        candidates = self._target_queue(envs)
        proofs: list[AutoProof] = []
        target_timeout = max(5, int(os.getenv("ALISX_EXECUTOR_TARGET_TIMEOUT_SEC", "30")))
        progress_every = max(1, int(os.getenv("ALISX_EXECUTOR_PROGRESS_EVERY", "5")))
        max_stage_sec = max(60, int(os.getenv("ALISX_EXECUTOR_MAX_STAGE_SEC", "900")))
        max_timeouts = max(1, int(os.getenv("ALISX_EXECUTOR_MAX_TIMEOUTS", "18")))
        max_replay_failures = max(10, int(os.getenv("ALISX_EXECUTOR_MAX_REPLAY_FAILURES", "140")))
        started = time.time()
        timeout_count = 0
        replay_failure_count = 0
        stop_reason = "completed"
        print(f"[ALIS][executor] targets={len(candidates)} timeout={target_timeout}s max_stage={max_stage_sec}s", flush=True)
        try:
            for idx, e in enumerate(candidates, 1):
                if time.time() - started > max_stage_sec:
                    stop_reason = f"stage_time_cap_{max_stage_sec}s"
                    proofs.append(AutoProof("SKIPPED", "executor_stage_time_cap", e.url, e.method, e.role.value, _score(e), f"executor reached hard stage cap {max_stage_sec}s; remaining targets skipped", "bounded executor", "stage_time_cap", e.source))
                    break
                if timeout_count >= max_timeouts:
                    stop_reason = f"timeout_cap_{max_timeouts}"
                    proofs.append(AutoProof("SKIPPED", "executor_timeout_cap", e.url, e.method, e.role.value, _score(e), f"executor reached timeout cap {max_timeouts}; remaining targets skipped", "bounded executor", "timeout_cap", e.source))
                    break
                if replay_failure_count >= max_replay_failures:
                    stop_reason = f"replay_failure_cap_{max_replay_failures}"
                    proofs.append(AutoProof("SKIPPED", "executor_replay_failure_cap", e.url, e.method, e.role.value, _score(e), f"executor reached replay failure cap {max_replay_failures}; remaining targets skipped", "bounded executor", "replay_failure_cap", e.source))
                    break
                try:
                    new_proofs = await asyncio.wait_for(self._execute_target(e, ids), timeout=target_timeout)
                    proofs.extend(new_proofs)
                    replay_failure_count += sum(1 for p in new_proofs if p.verdict in {"REPLAY_FAILED", "REPLAY_DEGRADED", "ERROR"} or "replay" in p.template.lower() and p.verdict in {"ERROR", "TIMEOUT"})
                except asyncio.TimeoutError:
                    timeout_count += 1
                    proofs.append(AutoProof("TIMEOUT", "executor_target_timeout", e.url, e.method, e.role.value, _score(e), f"target exceeded {target_timeout}s; skipped to keep organism alive", "bounded execution", "timeout", e.source))
                except Exception as exc:
                    err = f"{type(exc).__name__}: {exc}"
                    if any(x in err.lower() for x in ("targetclosed", "target page", "browser has been closed", "context or browser has been closed")):
                        try:
                            await self.fetcher.reset()
                        except Exception:
                            pass
                    proofs.append(AutoProof("ERROR", "executor", e.url, e.method, e.role.value, _score(e), f"executor error: {err[:500]}", "no exception", type(exc).__name__, e.source))
                if idx == 1 or idx % progress_every == 0 or idx == len(candidates):
                    counts = {}
                    for p in proofs:
                        counts[p.verdict] = counts.get(p.verdict, 0) + 1
                    print(f"[ALIS][executor] checked={idx}/{len(candidates)} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items())), flush=True)
                await asyncio.sleep(max(0.0, self.cfg.rate_limit_ms / 1000.0))
        finally:
            try:
                await self.fetcher.close()
            except Exception:
                pass
        self.writer.write_index(proofs)
        self._write_catalog_manifest()
        self._write_reports(proofs)
        self._write_executor_health(proofs, stop_reason, time.time() - started, timeout_count, replay_failure_count)
        return proofs

    def _chain_adaptive_boosts(self) -> set[str]:
        """Endpoints promoted by chain/adaptive/logic reports from earlier stages.

        This is the bridge that makes the executor attack by business logic instead
        of only by raw endpoint score. It never creates a new dangerous action; it
        only boosts already captured requests that chain analysis marked important.
        """
        boosts: set[str] = set()
        for name in ("AI_ORCHESTRATOR_PLAN.json", "CHAIN_BUILDER.json", "ADAPTIVE_ATTACK_PLANNER.json", "LOGIC_FUSION.json", "MODULE_EFFECTIVENESS.json", "IMPACT_CHAINS.json", "FINAL_CHAIN_SYNTHESIS.json", "OPERATOR_NEXT_ACTIONS.json", "EVIDENCE_CHAIN_EXECUTOR.json", "HIGH_ORDER_BUSINESS_LOGIC.json", "STATE_AWARE_CHAIN_EXECUTOR.json", "LIVING_CONTEXT.json"):
            path = self.report_dir / name
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            text = json.dumps(data, default=str)
            for m in re.finditer(r"https?://[^\s'\"<>]+", text):
                boosts.add(normalize_endpoint(m.group(0)))
            if isinstance(data, dict):
                for item in data.get("top_endpoints", []) or []:
                    ep = str(item.get("endpoint", ""))
                    if ep:
                        boosts.add(ep.split(" ", 1)[-1])
            elif isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        for key in ("endpoint", "target", "url"):
                            if item.get(key):
                                boosts.add(str(item[key]).split(" ", 1)[-1])
        return boosts

    def _role_endpoint_matrix(self, envs: list[RequestEnvelope]) -> dict[str, set[str]]:
        matrix: dict[str, set[str]] = {}
        for e in envs:
            matrix.setdefault(f"{e.method.upper()} {normalize_endpoint(e.url)}", set()).add(e.role.value)
        return matrix

    def _effective_score(self, e: RequestEnvelope, chain_boosts: set[str], role_matrix: dict[str, set[str]]) -> int:
        score = _score(e)
        norm = normalize_endpoint(e.url)
        if norm in chain_boosts or f"{e.method.upper()} {norm}" in chain_boosts:
            score += 35
        roles = role_matrix.get(f"{e.method.upper()} {norm}", set())
        if len(roles) >= 2:
            score += 20
        if _is_graphql_query(e):
            score += 12
        if classify_method(e.method, e.body).value == "mutation" and not _is_dangerous(e):
            score += 15
        blob = (e.url + " " + json.dumps(e.body, default=str)[:3000] + " " + json.dumps(e.response_body, default=str)[:5000]).lower()
        if any(k in blob for k in ("status", "verified", "role", "owner", "permission", "limit", "commission")):
            score += 15
        score += ai_priority_delta(e.url, e.body, e.response_body, self.report_dir)
        return max(0, score)

    def _target_queue(self, envs: list[RequestEnvelope]) -> list[RequestEnvelope]:
        seen: set[str] = set()
        out: list[RequestEnvelope] = []
        chain_boosts = self._chain_adaptive_boosts()
        role_matrix = self._role_endpoint_matrix(envs)
        ranked = sorted(envs, key=lambda e: self._effective_score(e, chain_boosts, role_matrix), reverse=True)
        for e in ranked:
            if high_value_filter_enabled() and is_noise_url(e.url):
                continue
            eff = self._effective_score(e, chain_boosts, role_matrix)
            if eff < self.min_score:
                continue
            if _is_dangerous(e) and not allow_legacy_destructive():
                continue
            key = f"{e.role.value}:{e.method}:{normalize_endpoint(e.url)}:{_hash(e.body)}"
            if key in seen:
                continue
            seen.add(key)
            out.append(e)
            if len(out) >= self.top:
                break
        return out

    async def _execute_target(self, e: RequestEnvelope, ids: dict[Role, set[str]]) -> list[AutoProof]:
        priority = _score(e)
        proofs: list[AutoProof] = []
        # 1. Validation-first original replay in live browser context.
        # Important: replay failure must NOT kill the whole auto-attack pass.
        # On modern apps, original request replay may fail because of runtime-only
        # tokens, one-time GraphQL variables, service workers, or WAF edge checks.
        # In that case we continue in degraded mode using the captured response as
        # the semantic baseline, and still run bounded auth/role/read checks.
        original = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=True), e.body, credentials="include")
        replay_ok = bool(e.status is None or original.get("status") == e.status)
        allow_degraded = os.getenv("ALISX_ALLOW_DEGRADED_LIVE_CHECKS", "true").strip().lower() in {"1", "true", "yes", "on"}
        if not replay_ok:
            proofs.append(AutoProof(
                "REPLAY_DEGRADED" if allow_degraded else "REPLAY_FAILED",
                "original_validation",
                e.url,
                e.method,
                e.role.value,
                priority,
                f"original replay status {original.get('status')} != captured {e.status}; continuing with captured baseline" if allow_degraded else f"original replay status {original.get('status')} != captured {e.status}",
                str(e.status),
                str(original.get("status")),
                e.source,
                evidence={"error": original.get("error"), "engine": original.get("engine"), "preview": _preview(original.get("body"))},
            ))
            if not allow_degraded:
                return proofs
            captured_body = e.response_body
            original = {
                "status": e.status,
                "body": captured_body,
                "body_hash": _hash(captured_body),
                "sensitive_paths": sensitive_paths(captured_body),
                "error": "captured_baseline_after_replay_mismatch",
                "engine": "captured:baseline",
            }
        else:
            proofs.append(AutoProof("CHECKED", "original_validation", e.url, e.method, e.role.value, priority, "original request replayed in browser context", str(e.status), str(original.get("status")), e.source, evidence={"engine": original.get("engine"), "sensitive_paths": original.get("sensitive_paths", [])[:20], "graphql": describe_graphql(e.body).to_dict() if "graphql" in e.url.lower() or is_safe_graphql_read(e.body) else None}))

        # 1b. Restored charged module catalog from user list (safe/guided + read-safe active probes).
        proofs.extend(await self._run_catalog_modules(e, original, priority))

        # 2. Auth boundary: anonymous and bad auth should not equal private authenticated body.
        anon = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=False), e.body, credentials="omit")
        bad = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=True, bad_auth=True), e.body, credentials="omit")
        if _has_private_200(anon) and anon.get("body_hash") == original.get("body_hash"):
            p = AutoProof("CONFIRMED_ACCESS_PROOF", "auth_boundary_anonymous", e.url, e.method, e.role.value, priority, "anonymous response matched authenticated private response", "401/403/sanitized", "200 private body", e.source, evidence={"anon": anon, "original_hash": original.get("body_hash")})
            proofs.append(self.writer.write_case(p, [{"name": "anonymous", "url": e.url, "method": e.method, "headers": _headers(e.headers, keep_auth=False), "body": e.body, "credentials": "omit"}]))
        elif _has_private_200(bad) and bad.get("body_hash") == original.get("body_hash"):
            p = AutoProof("CONFIRMED_ACCESS_PROOF", "auth_boundary_bad_auth", e.url, e.method, e.role.value, priority, "bad token response matched authenticated private response", "401/403/sanitized", "200 private body", e.source, evidence={"bad": bad, "original_hash": original.get("body_hash")})
            proofs.append(self.writer.write_case(p, [{"name": "bad_auth", "url": e.url, "method": e.method, "headers": _headers(e.headers, keep_auth=True, bad_auth=True), "body": e.body, "credentials": "omit"}]))
        elif anon.get("status") == 200 and _private_signal(anon) >= 35:
            p = AutoProof("SUSPECT", "auth_boundary_anonymous_private_200", e.url, e.method, e.role.value, priority, "anonymous request returned private-looking data, but body did not exactly match authenticated response", "401/403/sanitized", "200 private-looking body", e.source, evidence={"anon": anon, "delta": _semantic_delta(original, anon)})
            proofs.append(self.writer.write_case(p, [{"name": "anonymous_private_200", "url": e.url, "method": e.method, "headers": _headers(e.headers, keep_auth=False), "body": e.body, "credentials": "omit"}]))
        elif bad.get("status") == 200 and _private_signal(bad) >= 35:
            p = AutoProof("SUSPECT", "auth_boundary_bad_auth_private_200", e.url, e.method, e.role.value, priority, "bad token request returned private-looking data, but body did not exactly match authenticated response", "401/403/sanitized", "200 private-looking body", e.source, evidence={"bad": bad, "delta": _semantic_delta(original, bad)})
            proofs.append(self.writer.write_case(p, [{"name": "bad_auth_private_200", "url": e.url, "method": e.method, "headers": _headers(e.headers, keep_auth=True, bad_auth=True), "body": e.body, "credentials": "omit"}]))
        else:
            proofs.append(AutoProof("PROTECTED", "auth_boundary", e.url, e.method, e.role.value, priority, "anonymous/bad-auth did not match authenticated private body", "deny/sanitize", f"anon={anon.get('status')} bad={bad.get('status')}", e.source, evidence={"anon_status": anon.get("status"), "bad_status": bad.get("status")}))

        # 3. Cross-role same-request replay: execute the exact original read in the other live browser.
        # This catches endpoints where authorization is accidentally bound to the request object instead of the session.
        method_class = classify_method(e.method, e.body).value
        safe_read = method_class != "mutation" or _is_graphql_query(e)
        if safe_read and _aggression_level() >= 2:
            other_role = Role.VICTIM if e.role == Role.ATTACKER else Role.ATTACKER
            isolated_headers = _headers(e.headers, keep_auth=False)
            other = await self.fetcher.fetch(other_role, e.method, e.url, isolated_headers, e.body, credentials="include")
            delta = _semantic_delta(original, other)
            strong, strong_reason, owner_delta = is_strong_cross_role_proof(original, other)
            if strong:
                p = AutoProof("CONFIRMED_ACCESS_PROOF", "cross_role_same_request_isolated", e.url, e.method, e.role.value, priority + 8, f"{other_role.value} live session replayed {e.role.value} request without original auth headers and matched concrete owner/private markers", "different session should be denied or scoped", strong_reason, e.source, evidence={"original": original, "other_role": other, "delta": delta, "owner_delta": owner_delta, "proof_isolation": "stored Authorization/Cookie stripped; live role session only"})
                proofs.append(self.writer.write_case(p, [{"name": "cross_role_same_request_isolated", "url": e.url, "method": e.method, "headers": isolated_headers, "body": e.body, "credentials": "include"}]))
            elif other.get("status") == 200 and _private_signal(other) >= 35 and delta.get("same_status"):
                p = AutoProof("SUSPECT", "cross_role_same_request_needs_owner_marker", e.url, e.method, e.role.value, priority + 4, "other role received private-looking response under isolated session, but no concrete foreign owner marker was proven", "deny/scoped body", "200 private-looking body", e.source, evidence={"delta": delta, "owner_delta": owner_delta})
                proofs.append(self.writer.write_case(p, [{"name": "cross_role_same_request_needs_owner_marker", "url": e.url, "method": e.method, "headers": isolated_headers, "body": e.body, "credentials": "include"}]))
            else:
                proofs.append(AutoProof("PROTECTED", "cross_role_same_request_isolated", e.url, e.method, e.role.value, priority + 4, "other live role did not receive a confirmed foreign private response", "deny/scope", f"status={other.get('status')}", e.source, evidence={"delta": delta, "owner_delta": owner_delta}))

        # 4. Cross-user read/object substitution, only for read/query flows.
        if safe_read:
            src = ids.get(e.role, set())
            dst_role = Role.VICTIM if e.role == Role.ATTACKER else Role.ATTACKER
            dst = ids.get(dst_role, set())
            new_url, u_changed = _replace_ids(e.url, src, dst)
            new_body, b_changed = _replace_ids(e.body, src, dst)
            if u_changed or b_changed:
                cross = await self.fetcher.fetch(e.role, e.method, new_url, _headers(e.headers, keep_auth=False), new_body, credentials="include")
                if _has_private_200(cross) and cross.get("body_hash") != original.get("body_hash"):
                    p = AutoProof("SUSPECT", "cross_user_read", new_url, e.method, e.role.value, priority, f"{e.role.value} received private-looking body after replacing IDs with {dst_role.value} IDs", "403/404/sanitized", "200 private-looking body", e.source, evidence={"cross": cross, "mutated_from": e.url, "changed_url": u_changed, "changed_body": b_changed})
                    proofs.append(self.writer.write_case(p, [{"name": "cross_user_read", "url": new_url, "method": e.method, "headers": _headers(e.headers, keep_auth=False), "body": new_body, "credentials": "include"}]))
                else:
                    proofs.append(AutoProof("PROTECTED", "cross_user_read", new_url, e.method, e.role.value, priority, "cross-user replay did not expose different private body", "deny/sanitize", f"status={cross.get('status')}", e.source, evidence={"changed_url": u_changed, "changed_body": b_changed, "status": cross.get("status")}))
            else:
                proofs.append(AutoProof("SKIPPED", "cross_user_read", e.url, e.method, e.role.value, priority, "no role-owned identifiers to swap in this request", "swappable IDs", "none", e.source))

            # 5. Safe query-parser/state drift probes. This is automatic, bounded, and read-only.
            if e.method.upper() == "GET" and _aggression_level() >= 3 and os.getenv("ALISX_RUN_SAFE_QUERY_DRIFT", "true").lower() in {"1", "true", "yes", "on"}:
                for idx, vurl in enumerate(_safe_query_variants(e.url, limit=int(os.getenv("ALISX_QUERY_DRIFT_VARIANTS", "3"))), 1):
                    if vurl == e.url:
                        continue
                    resp = await self.fetcher.fetch(e.role, "GET", vurl, _headers(e.headers, keep_auth=True), None, credentials="include")
                    delta = _semantic_delta(original, resp)
                    drift = resp.get("status") == original.get("status") and resp.get("body_hash") != original.get("body_hash") and _private_signal(resp) >= 20
                    verdict = "SUSPECT" if drift else "PROTECTED"
                    reason = "safe query variant changed private-looking same-status response" if drift else "safe query variant did not reveal meaningful drift"
                    p = AutoProof(verdict, f"safe_query_drift_{idx}", vurl, "GET", e.role.value, priority + 3, reason, "stable/sanitized response", f"status={resp.get('status')}", e.source, evidence={"delta": delta, "variant_url": vurl})
                    if verdict == "SUSPECT":
                        proofs.append(self.writer.write_case(p, [{"name": f"safe_query_drift_{idx}", "url": vurl, "method": "GET", "headers": _headers(e.headers, keep_auth=True), "body": None, "credentials": "include"}]))
                    else:
                        proofs.append(p)
        else:
            # 6. Guarded mutation handling: classify/generate proof script, and optionally run inert client-trust probe only if explicitly enabled.
            if self.cfg.allow_mutations and "client_trust" in {x.strip() for x in self.cfg.allow_mutation_categories} and not _is_dangerous(e):
                probe_body, changed = _body_with_client_trust_probe(e.body)
                if changed:
                    resp = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=True), probe_body, credentials="include")
                    verdict = "SUSPECT" if resp.get("status") and int(resp.get("status")) >= 500 else "PROTECTED"
                    reason = "server errored on client-trust fields" if verdict == "SUSPECT" else "client-trust probe rejected/sanitized"
                    p = AutoProof(verdict, "client_trust_probe", e.url, e.method, e.role.value, priority, reason, "400/403/sanitized", f"status={resp.get('status')}", e.source, evidence={"response": resp, "probe_keys": sorted(CLIENT_TRUST_KEYS)})
                    if verdict == "SUSPECT":
                        proofs.append(self.writer.write_case(p, [{"name": "client_trust_probe", "url": e.url, "method": e.method, "headers": _headers(e.headers, keep_auth=True), "body": probe_body, "credentials": "include"}]))
                    else:
                        proofs.append(p)
                else:
                    proofs.append(AutoProof("SKIPPED", "client_trust_probe", e.url, e.method, e.role.value, priority, "body is not a JSON object; no safe client-trust probe", "object body", "none", e.source))
            elif not lab_max_power_enabled():
                proofs.append(AutoProof("SKIPPED", "mutation_guard", e.url, e.method, e.role.value, priority, "mutation endpoint not executed; enable ALISX_ALLOW_MUTATIONS and category client_trust for guarded probe", "safe sandbox", "disabled", e.source))
            else:
                resp = await self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=True), e.body, credentials="include")
                proofs.append(AutoProof("CHECKED", "mutation_guard_bypassed_by_lab_max_power", e.url, e.method, e.role.value, priority, "mutation endpoint executed because ALISX_LAB_MAX_POWER=true", "lab max power", f"status={resp.get('status')}", e.source, evidence={"response": resp}))
        return proofs


    async def _run_catalog_modules(self, e: RequestEnvelope, original: dict[str, Any], priority: int) -> list[AutoProof]:
        """Run the restored charged module catalog in a safe, validation-first way.

        The catalog includes every module from `модули.txt`. High-risk families are
        connected as guided/passive proof candidates; low-risk read checks can be
        executed automatically through the same CDP-native fetcher.
        """
        proofs: list[AutoProof] = []
        signals = signals_for_request(e)
        for sig in signals:
            if sig.verdict == "DISABLED":
                proofs.append(AutoProof("DISABLED", sig.module_id, e.url, e.method, e.role.value, priority + sig.priority, sig.reason, "module enabled", "disabled", e.source, evidence=sig.to_dict()))
                continue

            # GraphQL introspection read check.
            if sig.module_id == "graphql_introspection_burst" and os.getenv("ALISX_RUN_GRAPHQL_INTROSPECTION", "true").lower() in {"1", "true", "yes", "on"}:
                resp = await self.fetcher.fetch(e.role, "POST", e.url, _headers(e.headers, keep_auth=True), introspection_body(), credentials="include")
                body_text = json.dumps(resp.get("body"), default=str).lower()
                if resp.get("status") == 200 and "__schema" in body_text and "types" in body_text:
                    p = AutoProof("SUSPECT", sig.module_id, e.url, "POST", e.role.value, priority + sig.priority, "GraphQL introspection returned schema metadata", "introspection denied", "schema returned", e.source, evidence={"catalog_signal": sig.to_dict(), "response": resp})
                    proofs.append(self.writer.write_case(p, [{"name": "graphql_introspection", "url": e.url, "method": "POST", "headers": _headers(e.headers, keep_auth=True), "body": introspection_body(), "credentials": "include"}]))
                else:
                    proofs.append(AutoProof("PROTECTED", sig.module_id, e.url, "POST", e.role.value, priority + sig.priority, "GraphQL introspection did not expose schema", "deny/sanitize", f"status={resp.get('status')}", e.source, evidence={"catalog_signal": sig.to_dict(), "status": resp.get("status"), "error": resp.get("error")}))
                continue

            # HPP safe duplicate-param read check.
            if sig.module_id == "hpp_param_pollution" and os.getenv("ALISX_RUN_SAFE_HPP", "true").lower() in {"1", "true", "yes", "on"}:
                new_url = build_hpp_url(e.url)
                if new_url:
                    resp = await self.fetcher.fetch(e.role, "GET", new_url, _headers(e.headers, keep_auth=True), None, credentials="include")
                    drift = resp.get("status") == original.get("status") and resp.get("body_hash") != original.get("body_hash")
                    verdict = "SUSPECT" if drift else "PROTECTED"
                    reason = "duplicate query parameter changed same-status response" if drift else "duplicate query parameter did not create meaningful response drift"
                    p = AutoProof(verdict, sig.module_id, new_url, "GET", e.role.value, priority + sig.priority, reason, "same sanitized response", f"status={resp.get('status')}", e.source, evidence={"catalog_signal": sig.to_dict(), "response": resp, "original_hash": original.get("body_hash")})
                    if verdict == "SUSPECT":
                        proofs.append(self.writer.write_case(p, [{"name": "hpp_same_value_duplicate", "url": new_url, "method": "GET", "headers": _headers(e.headers, keep_auth=True), "body": None, "credentials": "include"}]))
                    else:
                        proofs.append(p)
                continue

            # Race turbo safe read duplicate check.
            if sig.module_id == "race_turbo" and os.getenv("ALISX_RUN_RACE_TURBO", "true").lower() in {"1", "true", "yes", "on"}:
                if e.method.upper() in {"GET", "HEAD"} or _is_graphql_query(e):
                    n = int(os.getenv("ALISX_RACE_TURBO_CONCURRENCY", "4"))
                    n = max(2, min(n, 8))
                    results = await asyncio.gather(*[self.fetcher.fetch(e.role, e.method, e.url, _headers(e.headers, keep_auth=True), e.body, credentials="include") for _ in range(n)])
                    hashes = {r.get("body_hash") for r in results}
                    statuses = {r.get("status") for r in results}
                    drift = len(hashes) > 1 or len(statuses) > 1
                    verdict = "SUSPECT" if drift else "PROTECTED"
                    reason = "concurrent read replay produced response/status drift" if drift else "concurrent read replay stayed stable"
                    proofs.append(AutoProof(verdict, sig.module_id, e.url, e.method, e.role.value, priority + sig.priority, reason, "stable idempotent response", f"statuses={sorted(str(x) for x in statuses)} hashes={len(hashes)}", e.source, evidence={"catalog_signal": sig.to_dict(), "results": results[:8]}))
                continue

            # Existing mass-assignment executor handles the active guarded body probe.
            if sig.module_id == "mass_assignment_hidden":
                proofs.append(AutoProof("CHECKED", sig.module_id, e.url, e.method, e.role.value, priority + sig.priority, "catalog mapped this endpoint to guarded client-trust/mass-assignment checks; active body probe is controlled by mutation policy", "rejected/sanitized", "delegated_to_client_trust_probe", e.source, evidence=sig.to_dict()))
                continue

            # High-risk modules are restored as integrated guided/passive modules, not destructive auto-exploits.
            proofs.append(AutoProof(sig.verdict, sig.module_id, e.url, e.method, e.role.value, priority + sig.priority, sig.reason, "manual authorized proof or safe gate", sig.mode, e.source, evidence=sig.to_dict()))
        return proofs


    def _write_executor_health(self, proofs: list[AutoProof], stop_reason: str, duration: float, timeout_count: int, replay_failure_count: int) -> None:
        counts: dict[str, int] = {}
        for p in proofs:
            counts[p.verdict] = counts.get(p.verdict, 0) + 1
        health = {
            "duration_sec": round(duration, 3),
            "stop_reason": stop_reason,
            "timeout_count": timeout_count,
            "replay_failure_count": replay_failure_count,
            "counts": counts,
            "executor_target_timeout_sec": int(os.getenv("ALISX_EXECUTOR_TARGET_TIMEOUT_SEC", "30")),
            "executor_max_stage_sec": int(os.getenv("ALISX_EXECUTOR_MAX_STAGE_SEC", "900")),
        }
        (self.report_dir / "EXECUTOR_HEALTH.json").write_text(json.dumps(health, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — Executor Health", "", f"- duration_sec: **{health['duration_sec']}**", f"- stop_reason: **{stop_reason}**", f"- timeout_count: **{timeout_count}**", f"- replay_failure_count: **{replay_failure_count}**", "", "## Counts"]
        for k, v in sorted(counts.items()):
            lines.append(f"- **{k}**: {v}")
        (self.report_dir / "EXECUTOR_HEALTH.md").write_text("\n".join(lines), encoding="utf-8")

    def _write_catalog_manifest(self) -> None:
        specs = [s.__dict__ for s in module_specs()]
        (self.report_dir / "ATTACK_MODULES.json").write_text(json.dumps(specs, indent=2, ensure_ascii=False), encoding="utf-8")
        lines = ["# ALIS X — Restored Attack Module Catalog", "", "These are the modules restored from `модули.txt`. Risky families are integrated as passive/guided checks; read-safe families can execute through CDP-native validation-first probes.", ""]
        for spec in module_specs():
            lines += [f"## {spec.name}", f"- id: `{spec.id}`", f"- category: `{spec.category}`", f"- mode: `{spec.mode}`", f"- env: `{spec.env_flag}`", f"- default: `{spec.default_enabled}`", f"- safety: {spec.safety}", f"- description: {spec.description}", ""]
        (self.report_dir / "ATTACK_MODULES.md").write_text("\n".join(lines), encoding="utf-8")

    def _write_reports(self, proofs: list[AutoProof]) -> None:
        data = [redact_obj(asdict(p)) for p in proofs]
        (self.report_dir / "NEXUS_AUTO_ATTACK.json").write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        counts: dict[str, int] = {}
        for p in proofs:
            counts[p.verdict] = counts.get(p.verdict, 0) + 1
        lines = ["# ALIS NEXUS — Auto Attack Executor", "", "Validation-first automatic proof executor. It uses captured-first/session-preserve flow, GraphQL operation-aware read checks, and live Chrome/CDP replay only when supplied/needed.", "", "## Summary"]
        for k, v in sorted(counts.items()):
            lines.append(f"- **{k}**: {v}")
        lines.append("")
        for i, p in enumerate(sorted(proofs, key=lambda x: (0 if x.verdict.startswith("CONFIRMED") else 1 if x.verdict == "SUSPECT" else 2, -x.priority)), 1):
            lines += [
                f"## {i}. {p.verdict} — {p.template}",
                f"- endpoint: `{p.method} {p.endpoint}`",
                f"- role: `{p.role}`",
                f"- priority: **{p.priority}**",
                f"- reason: {p.reason}",
                f"- expected: `{p.expected}`",
                f"- actual: `{p.actual}`",
            ]
            if p.command:
                lines += ["- verify command:", "```powershell", p.command, "```"]
            if p.case_dir:
                lines.append(f"- proof files: `{p.case_dir}`")
            lines.append("")
        (self.report_dir / "NEXUS_AUTO_ATTACK.md").write_text("\n".join(lines), encoding="utf-8")


def run_nexus_executor(input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports", proofs_dir: str | Path = "data/proofs", top: int = 80, min_score: int = 25, attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[AutoProof]:
    return NexusExecutor(input_dir=input_dir, report_dir=report_dir, proofs_dir=proofs_dir, top=top, min_score=min_score, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp).run()
