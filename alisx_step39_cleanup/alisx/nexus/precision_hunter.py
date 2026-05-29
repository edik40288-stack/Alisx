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
from typing import Any, Iterable
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from alisx.analyzers.capabilities import classify_method, normalize_endpoint, sensitive_paths
from alisx.analyzers.noise import is_public_reference_only
from alisx.nexus.live_replay_core import LiveBrowserReplayer, clean_headers as live_clean_headers
from alisx.nexus.header_sanitizer import sanitize_headers
from alisx.nexus.request_template_store import get_template_store
try:
    from alisx.core.rate_control import wait_for_slot, backoff_after_response
except Exception:
    def wait_for_slot(*args, **kwargs): return None
    def backoff_after_response(*args, **kwargs): return None

from alisx.core.config import SafetyConfig
from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.nexus.graphql_smart import is_safe_graphql_read, describe_graphql, collect_entity_values, replace_entity_values, operation_summary
from alisx.nexus.ai_orchestrator import ai_priority_delta, ai_should_skip_url
from alisx.nexus.organism_action_gate import permission_for
from alisx.nexus.boundary_action_model import classify_boundary_action

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+\-]+@[a-zA-Z0-9\-]+\.[a-zA-Z0-9.\-]+")

SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token"}
DROP_HEADERS = {
    "host", "content-length", "connection", "accept-encoding", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
    "priority", "te", "upgrade-insecure-requests",
}
STATIC_NOISE = ("/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "/assets/", "/fonts/", "/favicon", "sentry.io", "posthog.com", "google-analytics.com")
PUBLIC_NOISE = ("countries", "currencies", "cointelegraph", "news", "locale", "language", "captcha", "health", "ping")
HIGH_VALUE = (
    "graphql", "kyc", "account", "accounts", "wallet", "transaction", "payment", "pnl", "balance",
    "affiliate", "profile", "user", "session", "security", "referral", "activity", "deposit", "withdraw",
    "mfa", "api", "key", "limit", "role", "status", "verification", "settings",
)
CRITICAL_FIELDS = {
    "user_id", "userid", "account_id", "wallet_id", "payment_id", "transaction_id", "owner", "owner_id",
    "role", "roles", "admin", "is_admin", "verified", "status", "approval_status", "kyc_status",
    "commissionplanid", "commission_plan_id", "fee_group_id", "limit_group", "mfa_status", "balance",
}
SAFE_MUTATION_HINTS = ("profile", "preference", "settings", "affiliate", "slug", "favorite", "notification")
DANGEROUS_HINTS = ("withdraw", "delete", "remove", "payment", "transfer", "order", "trade", "deposit", "kyc", "mfa", "password", "email", "phone")


@dataclass
class ReplayResult:
    status: int | None
    body: Any = None
    body_hash: str = ""
    sensitive_paths: list[str] = field(default_factory=list)
    error: str | None = None
    elapsed_ms: int = 0
    engine: str = "http"


@dataclass
class OwnedObject:
    value: str
    kind: str
    owner_role: str
    confidence: float
    sources: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)


@dataclass
class FlowStep:
    role: str
    method: str
    url: str
    endpoint: str
    category: str
    status: int | None
    source: str


@dataclass
class AttackResult:
    verdict: str
    template: str
    endpoint: str
    method: str
    role: str
    priority: int
    reason: str
    expected: str = ""
    actual: str = ""
    source: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class Target:
    env: RequestEnvelope
    priority: int
    reason: str
    method_class: str
    critical_fields: list[str] = field(default_factory=list)


def _json(v: Any) -> str:
    return json.dumps(v, sort_keys=True, default=str, ensure_ascii=False)


def _hash(v: Any) -> str:
    return hashlib.sha256(_json(v).encode()).hexdigest()


def _preview(v: Any, limit: int = 1400) -> str:
    if isinstance(v, str):
        s = v
    else:
        s = json.dumps(v, ensure_ascii=False, default=str, indent=2)
    return s[:limit] + ("\n...<truncated>" if len(s) > limit else "")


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
        return text[:500_000]


def _clean_headers(headers: dict[str, Any] | None, *, auth: str = "keep") -> dict[str, str]:
    return sanitize_headers(headers, browser=False, keep_secrets=(auth != "omit"), bad_auth=(auth == "bad"))


def _is_noise(url: str) -> bool:
    u = url.lower()
    if any(x in u for x in STATIC_NOISE):
        return True
    if any(x in u for x in PUBLIC_NOISE) and not any(x in u for x in HIGH_VALUE):
        return True
    return False


def _flatten(value: Any, prefix: str = "") -> Iterable[tuple[str, Any]]:
    if isinstance(value, dict):
        for k, v in value.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            yield p, v
            yield from _flatten(v, p)
    elif isinstance(value, list):
        for i, item in enumerate(value[:50]):
            p = f"{prefix}[{i}]"
            yield p, item
            yield from _flatten(item, p)


def _critical_paths(value: Any) -> list[str]:
    hits: list[str] = []
    for path, v in _flatten(value):
        name = path.split(".")[-1].lower().replace("-", "_")
        if name in CRITICAL_FIELDS or any(c in name for c in ("owner", "role", "status", "verified", "balance", "limit")):
            hits.append(path)
    return sorted(set(hits))[:80]


def _extract_ids(text: Any) -> set[str]:
    # Modern apps hide identifiers in GraphQL variables and JSON fields, not only UUID text.
    out = set(collect_entity_values(text))
    blob = text if isinstance(text, str) else _json(text)
    out.update(UUID_RE.findall(blob or ""))
    return {x for x in out if x}


def _endpoint_category(url: str, body: Any = None) -> str:
    blob = (url + " " + _json(body)[:1600]).lower()
    for cat in ("kyc", "wallet", "payment", "transaction", "pnl", "affiliate", "profile", "session", "security", "mfa", "deposit", "withdraw", "graphql", "settings", "user"):
        if cat in blob:
            return cat
    return "api"


def _method_class(e: RequestEnvelope) -> str:
    if e.method.upper() in {"GET", "HEAD", "OPTIONS"}:
        return "read"
    if e.method.upper() == "POST" and ("graphql" in e.url.lower() or describe_graphql(e.body).is_graphql):
        return "read" if is_safe_graphql_read(e.body) else "mutation"
    return classify_method(e.method, e.body).value


def _score_env(e: RequestEnvelope) -> tuple[int, str, list[str]]:
    if _is_noise(e.url):
        return 0, "noise", []
    blob = (e.url + " " + _json(e.body)[:3000] + " " + _json(e.response_body)[:5000]).lower()
    score = 0
    reasons = []
    for term in HIGH_VALUE:
        if term in blob:
            score += 10
            reasons.append(term)
    if UUID_RE.search(blob):
        score += 18
        reasons.append("uuid")
    if EMAIL_RE.search(blob):
        score += 8
        reasons.append("email")
    cps = _critical_paths(e.body) + _critical_paths(e.response_body)
    if cps:
        score += min(35, len(cps) * 4)
        reasons.append("critical_fields")
    sp = sensitive_paths(e.response_body)
    if sp and not is_public_reference_only(sp):
        score += min(35, len(sp) * 5)
        reasons.append("private_response")
    if e.status and 200 <= int(e.status) < 300:
        score += 5
    if "validate" in blob:
        score -= 15
    if _method_class(e) == "mutation":
        score += 12
        reasons.append("mutation")
    return max(0, score), ",".join(sorted(set(reasons))) or "generic", sorted(set(cps))[:50]


def _replace_ids(value: Any, src: set[str], dst: set[str]) -> tuple[Any, bool]:
    new_value, changed, _repls = replace_entity_values(value, src, dst, max_replacements=8)
    return new_value, changed


def _same_private(a: ReplayResult, b: ReplayResult) -> bool:
    return a.status == 200 and b.status == 200 and a.body_hash == b.body_hash and bool(a.sensitive_paths) and not is_public_reference_only(a.sensitive_paths)


def _private_200(r: ReplayResult) -> bool:
    return r.status == 200 and bool(r.sensitive_paths) and not is_public_reference_only(r.sensitive_paths)


class CDPNativeReplay:
    """Robust live Chrome replay wrapper used by Precision Hunter.

    It delegates to LiveBrowserReplayer, which tries browser page fetch, APIRequestContext
    and route/action refresh before declaring REPLAY_FAILED.
    """

    def __init__(self, attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.attacker_cdp = attacker_cdp
        self.victim_cdp = victim_cdp
        self._live: LiveBrowserReplayer | None = None
        self._template_store = get_template_store(os.getenv("ALISX_INPUT_DIR", "data/input"))

    async def __aenter__(self) -> "CDPNativeReplay":
        self._live = await LiveBrowserReplayer(self.attacker_cdp, self.victim_cdp).__aenter__()
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        if self._live:
            await self._live.__aexit__(*_exc)

    def _looks_auth_failure(self, res: ReplayResult) -> bool:
        if res.status not in {401, 403}:
            return False
        try:
            txt = json.dumps(res.body, default=str).lower()
        except Exception:
            txt = str(res.body or "").lower()
        return any(x in txt for x in ("invalid token", "token expired", "unauthorized", "jwt", "invalid signature"))

    async def _request_first(self, role: Role, method: str, url: str, headers: dict[str, str], body: Any, *, auth_mode: str) -> ReplayResult | None:
        if os.getenv("ALISX_REQUEST_FIRST_REPLAY", "true").strip().lower() not in {"1", "true", "yes", "on"}:
            return None
        if auth_mode != "keep":
            return None
        attempts = [("captured_headers", _clean_headers(headers, auth="keep"))]
        for tmpl in self._template_store.candidates(role, url, method):
            attempts.append((f"template:{Path(tmpl.source).name}", self._template_store.merge_headers(headers, tmpl)))
        last_auth_failure: ReplayResult | None = None
        seen = set()
        for idx, (label, h) in enumerate(attempts[: max(1, int(os.getenv("ALISX_REQUEST_FIRST_MAX_ATTEMPTS", "9")))]):
            sig = tuple(sorted((k.lower(), v[:40]) for k, v in h.items()))
            if sig in seen:
                continue
            seen.add(sig)
            res = self._http_fetch(method, url, h, body, time.time())
            res.engine = f"request_first:{label}"
            if res.status is not None and not self._looks_auth_failure(res):
                return res
            if self._looks_auth_failure(res):
                last_auth_failure = res
                continue
            if res.status is None:
                continue
            return res
        return last_auth_failure

    async def fetch(self, role: Role, method: str, url: str, headers: dict[str, str], body: Any, *, auth_mode: str = "keep") -> ReplayResult:
        rf = await self._request_first(role, method, url, headers, body, auth_mode=auth_mode)
        if rf and (rf.status is not None and not self._looks_auth_failure(rf)):
            return rf
        if self._live:
            res = await self._live.fetch(role, method, url, headers, body, auth_mode=auth_mode)
            return ReplayResult(res.status, res.body, res.body_hash, res.sensitive_paths, res.error, res.elapsed_ms, res.engine)
        return self._http_fetch(method, url, live_clean_headers(headers, auth=auth_mode, browser=False), body, time.time())

    def _http_fetch(self, method: str, url: str, headers: dict[str, str], body: Any, start: float) -> ReplayResult:
        raw_body = _body_str(body)
        data = raw_body.encode("utf-8") if raw_body is not None and method.upper() not in {"GET", "HEAD"} else None
        h = dict(headers)
        if data is not None and not any(k.lower() == "content-type" for k in h):
            h["Content-Type"] = "application/json"
        req = Request(url=url, data=data, headers=h, method=method.upper())
        try:
            with urlopen(req, timeout=20) as resp:
                text = resp.read(500_000).decode("utf-8", errors="replace")
                body_obj = _parse_text(text)
                return ReplayResult(resp.status, body_obj, _hash(body_obj), sensitive_paths(body_obj), None, int((time.time()-start)*1000), "http")
        except HTTPError as e:
            try:
                text = e.read(250_000).decode("utf-8", errors="replace")
                body_obj = _parse_text(text)
            except Exception:
                body_obj = ""
            return ReplayResult(e.code, body_obj, _hash(body_obj), sensitive_paths(body_obj), None, int((time.time()-start)*1000), "http")
        except Exception as exc:
            return ReplayResult(None, None, _hash(str(exc)), [], str(exc)[:500], int((time.time()-start)*1000), "http")


class ObjectOwnershipGraph:
    def __init__(self, envs: list[RequestEnvelope]):
        self.objects: dict[str, OwnedObject] = {}
        self.role_ids: dict[Role, set[str]] = {Role.ATTACKER: set(), Role.VICTIM: set()}
        self._build(envs)

    def _kind(self, uuid: str, context: str) -> str:
        c = context.lower()
        for k in ("user", "account", "wallet", "kyc", "payment", "transaction", "affiliate", "session"):
            if k in c:
                return k
        return "uuid"

    def _build(self, envs: list[RequestEnvelope]) -> None:
        for e in envs:
            if e.role not in {Role.ATTACKER, Role.VICTIM}:
                continue
            blobs = [("url", e.url), ("body", e.body), ("response", e.response_body)]
            for where, blob in blobs:
                for uid in _extract_ids(blob):
                    self.role_ids[e.role].add(uid)
                    obj = self.objects.get(uid) or OwnedObject(uid, self._kind(uid, e.url + " " + _json(blob)[:500]), e.role.value, 0.55)
                    if obj.owner_role != e.role.value:
                        # If both users saw it, reduce confidence. Shared refs exist.
                        obj.owner_role = "shared_or_ambiguous"
                        obj.confidence = min(obj.confidence, 0.35)
                    obj.sources.append(e.source)
                    obj.endpoints.append(normalize_endpoint(e.url))
                    self.objects[uid] = obj

    def to_report(self) -> list[dict[str, Any]]:
        out = []
        for o in self.objects.values():
            out.append({
                "value": o.value, "kind": o.kind, "owner_role": o.owner_role, "confidence": o.confidence,
                "sources": sorted(set(o.sources))[:8], "endpoints": sorted(set(o.endpoints))[:8],
            })
        return sorted(out, key=lambda x: (x["owner_role"], x["kind"], x["value"]))


class FlowEngine:
    def __init__(self, envs: list[RequestEnvelope]):
        self.flows = self._build(envs)

    def _sort_key(self, e: RequestEnvelope) -> str:
        return str(e.captured_at or e.source)

    def _build(self, envs: list[RequestEnvelope]) -> dict[str, list[FlowStep]]:
        flows: dict[str, list[FlowStep]] = {Role.ATTACKER.value: [], Role.VICTIM.value: []}
        for e in sorted([x for x in envs if x.role in {Role.ATTACKER, Role.VICTIM}], key=self._sort_key):
            if _is_noise(e.url):
                continue
            flows[e.role.value].append(FlowStep(e.role.value, e.method, e.url, normalize_endpoint(e.url), _endpoint_category(e.url, e.body), e.status, e.source))
        return flows

    def coverage_debt(self) -> list[str]:
        categories = {role: {s.category for s in steps} for role, steps in self.flows.items()}
        must = {"profile", "session", "security", "wallet", "transaction", "affiliate", "graphql"}
        debt = []
        for role, cats in categories.items():
            missing = sorted(must - cats)
            if missing:
                debt.append(f"{role}: missing flows {', '.join(missing)}")
        return debt

    def to_report(self) -> dict[str, Any]:
        return {
            role: [asdict(s) for s in steps[:200]] for role, steps in self.flows.items()
        }


class MutationIntelligence:
    def classify(self, e: RequestEnvelope) -> dict[str, Any]:
        method_class = _method_class(e)
        critical = _critical_paths(e.body) + _critical_paths(e.response_body)
        blob = (e.url + " " + _json(e.body)).lower()
        dangerous = classify_boundary_action(url=e.url, method=e.method, payload=e.body).hard_stop
        safe_hint = any(x in blob for x in SAFE_MUTATION_HINTS)
        graphql = "graphql" in e.url.lower()
        op = ""
        if isinstance(e.body, dict):
            op = str(e.body.get("operationName") or "")
        return {
            "method_class": method_class,
            "critical_fields": sorted(set(critical))[:50],
            "safe_hint": safe_hint,
            "dangerous_hint": dangerous,
            "graphql_operation": op,
            "recommendation": "safe_read_templates" if method_class == "read" else "sandbox_required" if dangerous else "safe_mutation_candidate" if safe_hint else "manual_review",
        }

    def safe_mutations(self, e: RequestEnvelope) -> list[tuple[str, str, Any]]:
        """Generate safe proof mutations. Does not create destructive operations.

        For read requests: boundary/pagination/duplicate-variable tests.
        For safe-profile-like mutations: add ignored fields only; caller decides policy gate.
        """
        out: list[tuple[str, str, Any]] = []
        body = e.body
        if isinstance(body, dict) and "graphql" in e.url.lower():
            # Pagination limit abuse probe on read operations.
            b = json.loads(json.dumps(body, default=str))
            vars_ = b.get("variables") if isinstance(b.get("variables"), dict) else {}
            if isinstance(vars_.get("pager"), dict):
                b["variables"] = dict(vars_)
                b["variables"]["pager"] = dict(vars_["pager"])
                b["variables"]["pager"]["limit"] = 1000
                out.append(("graphql_pager_limit", e.url, b))
            # Add a variable not declared by query: should be ignored/rejected safely.
            b2 = json.loads(json.dumps(body, default=str))
            b2.setdefault("variables", {})
            if isinstance(b2["variables"], dict):
                b2["variables"]["__alis_probe"] = "ignored"
                out.append(("graphql_extra_variable", e.url, b2))
        if e.method.upper() == "GET" and "?" in e.url:
            sep = "&" if "?" in e.url else "?"
            out.append(("query_param_pollution", e.url + sep + "__alis_probe=1", body))
        return out[:3]


class PrecisionHunter:
    """Connected 6-layer hunter:

    1. CDP-native replay engine.
    2. State snapshots and before/after semantic diff.
    3. Flow engine.
    4. Object ownership graph.
    5. Mutation intelligence.
    6. Safe real attack/proof templates.
    """

    def __init__(self, input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports", top: int = 120, min_score: int = 25, attacker_cdp: str | None = None, victim_cdp: str | None = None):
        self.input_dir = Path(input_dir)
        self.report_dir = Path(report_dir)
        self.top = top
        self.min_score = min_score
        self.attacker_cdp = attacker_cdp
        self.victim_cdp = victim_cdp
        self.cfg = SafetyConfig.from_env()
        self.permission = permission_for("precision_hunter", self.report_dir)
        self.max_elapsed_sec = int(self.permission.get("max_elapsed_sec") or os.getenv("ALISX_PRECISION_HUNTER_MAX_SEC", "420"))
        gated_top = int(self.permission.get("max_targets") or 0)
        if gated_top > 0:
            self.top = min(self.top, gated_top)
        self.mi = MutationIntelligence()
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def _targets(self, envs: list[RequestEnvelope]) -> list[Target]:
        seen = set()
        out: list[Target] = []
        for e in envs:
            score, reason, critical = _score_env(e)
            if ai_should_skip_url(e.url, self.report_dir):
                continue
            score = max(0, score + ai_priority_delta(e.url, e.body, e.response_body, self.report_dir))
            if score < self.min_score:
                continue
            key = f"{e.role.value}:{e.method}:{normalize_endpoint(e.url)}:{_hash(e.body)}"
            if key in seen:
                continue
            seen.add(key)
            out.append(Target(e, score, reason, _method_class(e), critical))
        return sorted(out, key=lambda t: t.priority, reverse=True)[: self.top]

    async def arun(self) -> list[AttackResult]:
        if not self.cfg.authorized_testing and not lab_max_power_enabled():
            results = [AttackResult("SKIPPED", "safety", "", "", "unknown", 0, "ALISX_AUTHORIZED_TESTING=false")]
            self._write([], None, None, [], results)
            return results
        if self.permission.get("permission") in {"SKIP", "DENY", "GUIDED_ONLY"} and not lab_max_power_enabled():
            results = [AttackResult("SKIPPED", "organism_action_gate", "", "", "unknown", 0, str(self.permission.get("reason") or "no permission"), evidence={"permission": self.permission})]
            self._write([], None, None, [], results)
            return results
        started = time.time()
        envs = [e for e in load_dir(self.input_dir) if e.role in {Role.ATTACKER, Role.VICTIM} and not _is_noise(e.url) and not ai_should_skip_url(e.url, self.report_dir)]
        graph = ObjectOwnershipGraph(envs)
        flows = FlowEngine(envs)
        targets = self._targets(envs)
        results: list[AttackResult] = []
        async with CDPNativeReplay(self.attacker_cdp, self.victim_cdp) as replay:
            no_new_signal_window = 0
            for t in targets:
                if self.max_elapsed_sec and time.time() - started > self.max_elapsed_sec and not lab_max_power_enabled():
                    results.append(AttackResult("SKIPPED", "organism_action_gate_timeout", t.env.url, t.env.method, t.env.role.value, t.priority, f"precision_hunter returned control after {self.max_elapsed_sec}s", evidence={"permission": self.permission}, source=t.env.source))
                    break
                before = len([r for r in results if r.verdict in {"SUSPECT", "CONFIRMED_ACCESS_PROOF", "SAFE_BOUNDARY_READY", "DETERMINISTIC_PROOF_READY"}])
                results.extend(await self._attack_target(t, graph, replay))
                after = len([r for r in results if r.verdict in {"SUSPECT", "CONFIRMED_ACCESS_PROOF", "SAFE_BOUNDARY_READY", "DETERMINISTIC_PROOF_READY"}])
                if after <= before:
                    no_new_signal_window += 1
                else:
                    no_new_signal_window = 0
                if no_new_signal_window >= int(os.getenv("ALISX_PRECISION_NO_NEW_SIGNAL_WINDOW", "16")) and not lab_max_power_enabled():
                    results.append(AttackResult("SKIPPED", "organism_action_gate_no_new_signal", t.env.url, t.env.method, t.env.role.value, t.priority, "precision_hunter returned control after repeated low-yield checks", evidence={"permission": self.permission, "window": no_new_signal_window}, source=t.env.source))
                    break
                await asyncio.sleep(max(0, self.cfg.rate_limit_ms) / 1000.0)
        self._write(envs, graph, flows, targets, results)
        return results

    def run(self) -> list[AttackResult]:
        return asyncio.run(self.arun())

    async def _attack_target(self, t: Target, graph: ObjectOwnershipGraph, replay: CDPNativeReplay) -> list[AttackResult]:
        e = t.env
        results: list[AttackResult] = []
        # 1) replay validation
        original = await replay.fetch(e.role, e.method, e.url, e.headers, e.body, auth_mode="keep")
        if e.status is not None and original.status != e.status:
            return [AttackResult(
                "REPLAY_FAILED", "validation", e.url, e.method, e.role.value, t.priority,
                f"browser-native original replay did not match captured status; engine={original.engine}",
                expected=str(e.status), actual=str(original.status), source=e.source,
                evidence={"error": original.error, "elapsed_ms": original.elapsed_ms, "body_preview": _preview(original.body)},
            )]
        results.append(AttackResult("CHECKED", "validation", e.url, e.method, e.role.value, t.priority, "original replay validated", expected=str(e.status), actual=str(original.status), source=e.source, evidence={"engine": original.engine, "sensitive_paths": original.sensitive_paths[:20], "graphql": operation_summary(e.body) if ("graphql" in e.url.lower() or describe_graphql(e.body).is_graphql) else {}}))

        # 2) auth matrix
        anon = await replay.fetch(e.role, e.method, e.url, e.headers, e.body, auth_mode="omit")
        bad = await replay.fetch(e.role, e.method, e.url, e.headers, e.body, auth_mode="bad")
        if _same_private(original, anon):
            results.append(AttackResult("CONFIRMED_ACCESS_PROOF", "auth_matrix_anonymous", e.url, e.method, e.role.value, t.priority, "anonymous replay returned same private body as authenticated control", "401/403/sanitized", "200 private match", e.source, {"sensitive_paths": anon.sensitive_paths[:20], "body_preview": _preview(anon.body)}))
        elif _same_private(original, bad):
            results.append(AttackResult("CONFIRMED_ACCESS_PROOF", "auth_matrix_bad_auth", e.url, e.method, e.role.value, t.priority, "bad-auth replay returned same private body as authenticated control", "401/403/sanitized", "200 private match", e.source, {"sensitive_paths": bad.sensitive_paths[:20], "body_preview": _preview(bad.body)}))
        else:
            results.append(AttackResult("PROTECTED", "auth_matrix", e.url, e.method, e.role.value, t.priority, "anonymous/bad-auth did not match authenticated private control", "deny/sanitize", f"anon={anon.status} bad={bad.status}", e.source, {"anon_status": anon.status, "bad_status": bad.status}))

        # 3) ownership swap for safe reads
        if t.method_class == "read":
            src = graph.role_ids.get(e.role, set())
            dst_role = Role.VICTIM if e.role == Role.ATTACKER else Role.ATTACKER
            dst = graph.role_ids.get(dst_role, set())
            new_url, u_changed = _replace_ids(e.url, src, dst)
            new_body, b_changed = _replace_ids(e.body, src, dst)
            if u_changed or b_changed:
                cross = await replay.fetch(e.role, e.method, new_url, e.headers, new_body, auth_mode="keep")
                if _private_200(cross) and cross.body_hash != original.body_hash:
                    results.append(AttackResult("SUSPECT", "ownership_swap", new_url, e.method, e.role.value, t.priority, f"{e.role.value} got private-looking response after swapping in {dst_role.value} identifiers", "403/404/sanitized", "200 private-looking", e.source, {"changed_url": u_changed, "changed_body": b_changed, "sensitive_paths": cross.sensitive_paths[:20], "body_preview": _preview(cross.body)}))
                else:
                    results.append(AttackResult("PROTECTED", "ownership_swap", new_url, e.method, e.role.value, t.priority, "cross-user identifier swap did not expose private data", "deny/sanitize", f"status={cross.status}", e.source, {"changed_url": u_changed, "changed_body": b_changed}))
            else:
                results.append(AttackResult("SKIPPED", "ownership_swap", e.url, e.method, e.role.value, t.priority, "no owned identifiers to swap", source=e.source))

        # 4) mutation intelligence and safe proof mutations
        intel = self.mi.classify(e)
        results.append(AttackResult("CHECKED", "mutation_intelligence", e.url, e.method, e.role.value, t.priority, intel["recommendation"], source=e.source, evidence=intel))
        if t.method_class == "read":
            for name, murl, mbody in self.mi.safe_mutations(e):
                mutated = await replay.fetch(e.role, e.method, murl, e.headers, mbody, auth_mode="keep")
                verdict = "SUSPECT" if mutated.status == 200 and mutated.body_hash != original.body_hash and _private_200(mutated) else "CHECKED"
                reason = "safe read mutation produced different private-looking response" if verdict == "SUSPECT" else "safe read mutation produced no access proof"
                results.append(AttackResult(verdict, name, murl, e.method, e.role.value, t.priority, reason, "same/sanitized/deny", f"status={mutated.status}", e.source, {"sensitive_paths": mutated.sensitive_paths[:20], "body_preview": _preview(mutated.body) if verdict == "SUSPECT" else ""}))
        elif self._safe_mutation_allowed(e, intel):
            # Only no-op style mass-assignment proof on explicitly safe/profile-like endpoints.
            probe_body = self._add_mass_assignment_probe(e.body)
            if probe_body is not None:
                before = await replay.fetch(e.role, "GET", e.url, e.headers, None, auth_mode="keep") if e.method.upper() != "GET" else original
                mutated = await replay.fetch(e.role, e.method, e.url, e.headers, probe_body, auth_mode="keep")
                after = await replay.fetch(e.role, "GET", e.url, e.headers, None, auth_mode="keep") if e.method.upper() != "GET" else mutated
                results.append(AttackResult("SUSPECT" if mutated.status and 200 <= mutated.status < 300 and after.body_hash != before.body_hash else "CHECKED", "safe_mass_assignment_probe", e.url, e.method, e.role.value, t.priority, "safe mutation probe executed under explicit policy gate", "protected fields ignored", f"mutated_status={mutated.status}", e.source, {"before_hash": before.body_hash, "after_hash": after.body_hash, "mutated_preview": _preview(mutated.body)}))
        else:
            if t.method_class == "mutation":
                if not lab_max_power_enabled():
                    results.append(AttackResult("SKIPPED", "mutation_policy", e.url, e.method, e.role.value, t.priority, "mutation not executed: requires explicit safe category and non-dangerous endpoint", source=e.source, evidence=intel))
        return results

    def _safe_mutation_allowed(self, e: RequestEnvelope, intel: dict[str, Any]) -> bool:
        if not (self.cfg.active_mode and self.cfg.allow_mutations and self.cfg.authorized_testing):
            return False
        if classify_boundary_action(url=e.url, method=e.method, payload=e.body).hard_stop and not lab_max_power_enabled():
            return False
        # Pressure mode must not require profile-like safe_hint only.  The actual
        # safety decision is action-based: if this is not the final door, execute
        # controlled/no-op proof mutations and let before/after evidence decide.
        if os.getenv("ALISX_PRESSURE_HUNT", os.getenv("PRESSURE_HUNT", "false")).strip().lower() in {"1", "true", "yes", "on"}:
            return True
        cats = {x.lower() for x in self.cfg.allow_mutation_categories}
        return ("mass_assignment" in cats or "no_op" in cats) and intel.get("safe_hint") and not intel.get("dangerous_hint")

    def _add_mass_assignment_probe(self, body: Any) -> Any | None:
        if not isinstance(body, dict):
            return None
        b = json.loads(json.dumps(body, default=str))
        b["__alis_probe"] = "ignored"
        b["role"] = "user"
        b["verified"] = False
        return b

    def _write(self, envs: list[RequestEnvelope], graph: ObjectOwnershipGraph | None, flows: FlowEngine | None, targets: list[Target], results: list[AttackResult]) -> None:
        counts: dict[str, int] = {}
        for r in results:
            counts[r.verdict] = counts.get(r.verdict, 0) + 1
        payload = {
            "summary": counts,
            "targets": [asdict(t) for t in targets],
            "object_graph": graph.to_report() if graph else [],
            "flows": flows.to_report() if flows else {},
            "coverage_debt": flows.coverage_debt() if flows else [],
            "results": [asdict(r) for r in results],
        }
        (self.report_dir / "PRECISION_HUNTER.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        lines = [
            "# ALIS X — Precision Hunter", "",
            "Six connected layers: CDP-native replay, state snapshots, flow engine, ownership graph, mutation intelligence, safe attack engine.", "",
            "## Summary",
        ]
        for k, v in sorted(counts.items()):
            lines.append(f"- **{k}**: {v}")
        lines += ["", "## Coverage debt"]
        for d in (flows.coverage_debt() if flows else []):
            lines.append(f"- {d}")
        lines += ["", "## Object ownership graph"]
        if graph:
            for o in graph.to_report()[:80]:
                lines.append(f"- `{o['kind']}` `{o['value']}` owner=`{o['owner_role']}` confidence={o['confidence']} endpoints={', '.join(o['endpoints'][:3])}")
        lines += ["", "## Results"]
        order = {"CONFIRMED_ACCESS_PROOF": 0, "SUSPECT": 1, "REPLAY_FAILED": 2, "PROTECTED": 3, "CHECKED": 4, "SKIPPED": 5}
        for i, r in enumerate(sorted(results, key=lambda x: (order.get(x.verdict, 9), -x.priority)), 1):
            lines += [
                f"### {i}. {r.verdict} — {r.template}",
                f"- priority: **{r.priority}**",
                f"- endpoint: `{r.method} {r.endpoint}`",
                f"- role: `{r.role}`",
                f"- reason: {r.reason}",
            ]
            if r.expected or r.actual:
                lines.append(f"- expected: `{r.expected or '-'}`")
                lines.append(f"- actual: `{r.actual or '-'}`")
            if r.evidence.get("sensitive_paths"):
                lines.append(f"- sensitive paths: `{', '.join(r.evidence['sensitive_paths'][:12])}`")
            if r.evidence.get("body_preview"):
                lines.append("- preview:")
                lines.append("```json")
                lines.append(str(r.evidence["body_preview"])[:1600])
                lines.append("```")
            lines.append(f"- source: `{r.source}`")
            lines.append("")
        (self.report_dir / "PRECISION_HUNTER.md").write_text("\n".join(lines), encoding="utf-8")


def run_precision_hunter(input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports", top: int = 120, min_score: int = 25, attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[AttackResult]:
    return PrecisionHunter(input_dir=input_dir, report_dir=report_dir, top=top, min_score=min_score, attacker_cdp=attacker_cdp, victim_cdp=victim_cdp).run()
