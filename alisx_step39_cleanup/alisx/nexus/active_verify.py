from __future__ import annotations

import json
import os
import re
import time
import hashlib
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from alisx.core.env_policy import lab_max_power_enabled

try:
    from alisx.core.rate_control import wait_for_slot, backoff_after_response
except Exception:
    def wait_for_slot(*args, **kwargs): return None
    def backoff_after_response(*args, **kwargs): return None

from alisx.core.config import SafetyConfig
from alisx.core.loader import load_dir
from alisx.core.models import RequestEnvelope, Role
from alisx.nexus.header_sanitizer import sanitize_headers
from alisx.analyzers.capabilities import normalize_endpoint, sensitive_paths, classify_method
from alisx.analyzers.noise import is_public_reference_only, NOISE_TERMS, HIGH_VALUE_TERMS
from alisx.nexus.graphql_smart import describe_graphql, is_graphql_body, is_safe_graphql_read, collect_entity_values, replace_entity_values, graphql_fingerprint, operation_summary
from alisx.core.active_request import ActiveRequest

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token", "csrf-token"}
HOP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}
STATIC_PATTERNS = ("/_next/", ".js", ".css", "/cdn/", "/cdn-cgi/", "/assets/", "/images/", "/fonts/", "/favicon")
PUBLIC_PATTERNS = ("countries", "currencies", "currency", "cointelegraph", "news", "locale", "language", "captcha", "health", "ping")
HIGH_VALUE_PATTERNS = ("kyc", "account", "wallet", "transaction", "balance", "affiliate", "profile", "user", "withdraw", "deposit", "graphql", "session", "security", "referral", "activity", "settings")

@dataclass
class ReplayEvidence:
    name: str
    status: int | None
    body_hash: str
    sensitive_paths: list[str]
    body_preview: str
    error: str | None = None

@dataclass
class VerificationFinding:
    verdict: str
    category: str
    severity: str
    endpoint: str
    method: str
    reason: str
    confidence: float
    evidence: dict[str, Any] = field(default_factory=dict)


def _json_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()


def _preview(value: Any, limit: int = 2400) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str, indent=2) if not isinstance(value, str) else value
    return text[:limit] + ("\n...<truncated>" if len(text) > limit else "")


def _role_ids(envs: list[RequestEnvelope]) -> dict[str, set[str]]:
    out = {Role.ATTACKER.value: set(), Role.VICTIM.value: set()}
    for e in envs:
        if e.role.value not in out:
            continue
        # Old code only collected UUIDs. Modern GraphQL apps hide object IDs in
        # variables/input/response fields (accountId, walletId, nodeId, numeric ids).
        out[e.role.value].update(collect_entity_values(e.url, e.body, e.response_body))
    return out


def _headers_for_replay(headers: dict[str, str], keep_auth: bool = True) -> dict[str, str]:
    # Unified execution sanitizer.  Older verifier code used a local HOP_HEADERS
    # list and missed HTTP/2 pseudo-header variants such as b':Authority'.
    # Keep authorized empty-account secrets when requested, but always remove
    # transport-impossible headers before urllib/http replay.
    out = sanitize_headers(headers, browser=False, keep_secrets=keep_auth)
    out.setdefault("User-Agent", "ALIS-NEXUS-authorized-verifier/1.0")
    return out


def _bad_auth_headers(headers: dict[str, str]) -> dict[str, str]:
    return sanitize_headers(headers, browser=False, keep_secrets=True, bad_auth=True)


def _anonymous_headers(headers: dict[str, str]) -> dict[str, str]:
    return _headers_for_replay(headers, keep_auth=False)


def _body_bytes(body: Any) -> bytes | None:
    if body is None:
        return None
    if isinstance(body, (dict, list)):
        return json.dumps(body, ensure_ascii=False).encode("utf-8")
    if isinstance(body, str):
        return body.encode("utf-8")
    return json.dumps(body, default=str, ensure_ascii=False).encode("utf-8")


def _is_graphql_mutation(body: Any) -> bool:
    op = describe_graphql(body)
    return op.is_graphql and op.kind in {"mutation", "subscription"}

def _is_graphql_read(body: Any) -> bool:
    return is_safe_graphql_read(body)


def _is_noise_url(url: str) -> bool:
    u = url.lower()
    if any(x in u for x in STATIC_PATTERNS):
        return True
    # public reference endpoints are not worth active verification unless mixed with high-value terms.
    if any(x in u for x in PUBLIC_PATTERNS) and not any(x in u for x in HIGH_VALUE_PATTERNS):
        return True
    return False


def _score_env(e: RequestEnvelope) -> int:
    text = (e.url + " " + json.dumps(e.body, default=str)[:2000] + " " + json.dumps(e.response_body, default=str)[:4000]).lower()
    score = 0
    for x in HIGH_VALUE_PATTERNS:
        if x in text:
            score += 20
    score += len(sensitive_paths(e.response_body)) * 5
    if UUID_RE.search(text):
        score += 15
    if _is_noise_url(e.url):
        score -= 100
    if "validate" in text:
        score -= 35
    return max(0, score)


def _mutate_value(value: Any, src_ids: set[str], dst_ids: set[str]) -> tuple[Any, bool]:
    changed = False
    if isinstance(value, str):
        nv = value
        for s in sorted(src_ids, key=len, reverse=True):
            for d in dst_ids:
                if s in nv and s != d:
                    nv = nv.replace(s, d)
                    changed = True
                    break
        return nv, changed
    if isinstance(value, list):
        arr=[]
        for item in value:
            ni, ch = _mutate_value(item, src_ids, dst_ids)
            changed = changed or ch
            arr.append(ni)
        return arr, changed
    if isinstance(value, dict):
        obj={}
        for k, v in value.items():
            nk, chk = _mutate_value(k, src_ids, dst_ids)
            nv, chv = _mutate_value(v, src_ids, dst_ids)
            changed = changed or chk or chv
            obj[nk] = nv
        return obj, changed
    return value, False


def _replace_url_ids(url: str, src_ids: set[str], dst_ids: set[str]) -> tuple[str, bool]:
    return _mutate_value(url, src_ids, dst_ids)  # type: ignore[return-value]


def _same_private_body(a: ReplayEvidence, b: ReplayEvidence) -> bool:
    return a.status == 200 and b.status == 200 and a.body_hash == b.body_hash and bool(a.sensitive_paths) and not is_public_reference_only(a.sensitive_paths)


def _request_once(method: str, url: str, headers: dict[str, str], body: Any, timeout: int = 18) -> ReplayEvidence:
    active_req = ActiveRequest(method=method, url=url, headers=dict(headers), body=body, reason="active_verify")
    try:
        active_req.assert_valid()
    except Exception as exc:
        return ReplayEvidence("", None, _json_hash(str(exc)), [], "", error=str(exc)[:500])
    data = _body_bytes(body)
    h = dict(headers)
    if data is not None and not any(k.lower() == "content-type" for k in h):
        h["Content-Type"] = "application/json"
    req = Request(url=url, data=data, headers=h, method=method.upper())
    wait_for_slot(active_req.host, reason=active_req.reason)
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read(500_000)
            ct = resp.headers.get("content-type", "")
            parsed: Any
            text = raw.decode("utf-8", errors="replace")
            if "json" in ct.lower():
                try:
                    parsed = json.loads(text)
                except Exception:
                    parsed = text
            else:
                parsed = text
            paths = sensitive_paths(parsed)
            backoff_after_response(active_req.host, resp.status, dict(resp.headers))
            return ReplayEvidence("", resp.status, _json_hash(parsed), paths, _preview(parsed))
    except HTTPError as e:
        try:
            raw = e.read(200_000)
            text = raw.decode("utf-8", errors="replace")
            parsed = json.loads(text) if "json" in (e.headers.get("content-type", "").lower()) else text
        except Exception:
            parsed = None
        backoff_after_response(active_req.host, e.code, dict(e.headers))
        return ReplayEvidence("", e.code, _json_hash(parsed), sensitive_paths(parsed), _preview(parsed), None)
    except (URLError, TimeoutError, Exception) as e:
        return ReplayEvidence("", None, _json_hash(str(e)), [], "", error=str(e)[:500])


def _graphql_diag(e: RequestEnvelope) -> dict[str, Any]:
    op = describe_graphql(e.body)
    ids = sorted(collect_entity_values(e.body))[:40]
    return {
        "is_graphql": op.is_graphql,
        "kind": op.kind,
        "operation": op.name,
        "fingerprint": graphql_fingerprint(e.body),
        "batched": op.batched,
        "reason": op.reason,
        "candidate_ids_in_body": ids,
        "operation_summary": operation_summary(e.body) if is_graphql_body(e.body) else {},
    }


def _is_safe_read_request(e: RequestEnvelope) -> bool:
    if e.method.upper() in {"GET", "HEAD", "OPTIONS"}:
        return True
    if e.method.upper() == "POST" and _is_graphql_read(e.body):
        return True
    return classify_method(e.method, e.body).value != "mutation"


class ActiveVerifier:
    def __init__(self, input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports", top: int = 20, min_score: int = 40):
        self.input_dir = Path(input_dir)
        self.report_dir = Path(report_dir)
        self.top = top
        self.min_score = min_score
        self.cfg = SafetyConfig.from_env()
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir = Path("data/evidence/active_verify")
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> list[VerificationFinding]:
        if not self.cfg.authorized_testing and not lab_max_power_enabled():
            findings = [VerificationFinding("SKIPPED", "safety", "info", "", "", "ALISX_AUTHORIZED_TESTING is false", 1.0)]
            self._write_reports(findings)
            return findings
        # Always build the empty-account/no-money surface report before active replay.
        # This keeps NEXUS useful even when accounts have no KYC, no deposits, and no transactions yet.
        try:
            from alisx.nexus.no_money_hunter import build_no_money_report
            self.no_money_report = build_no_money_report(self.input_dir, self.report_dir)
        except Exception as exc:
            self.no_money_report = None
            print(f"[NO-MONEY] report failed: {exc}")

        envs = [e for e in load_dir(self.input_dir) if e.role in {Role.ATTACKER, Role.VICTIM} and not _is_noise_url(e.url)]
        ids = _role_ids(envs)
        candidates = sorted([e for e in envs if _score_env(e) >= self.min_score], key=_score_env, reverse=True)[: self.top]
        findings: list[VerificationFinding] = []
        seen: set[str] = set()
        for e in candidates:
            key = f"{e.role.value}:{e.method}:{e.url}:{_json_hash(e.body)}"
            if key in seen:
                continue
            seen.add(key)
            gql = describe_graphql(e.body)
            if gql.is_graphql and gql.kind in {"mutation", "subscription"} and not lab_max_power_enabled():
                findings.append(VerificationFinding("SKIPPED", "graphql_mutation_guard", "info", normalize_endpoint(e.url), e.method, "GraphQL mutation/subscription not executed by safe active verifier", 0.9, _graphql_diag(e)))
                continue
            if not _is_safe_read_request(e) and not lab_max_power_enabled():
                findings.append(VerificationFinding("SKIPPED", "mutation_guard", "info", normalize_endpoint(e.url), e.method, "non-read endpoint requires separate sandbox/no-op verifier", 0.9))
                continue
            findings.extend(self._verify_auth_boundary(e))
            findings.extend(self._verify_cross_user(e, ids))
            time.sleep(max(0, self.cfg.rate_limit_ms) / 1000.0)
        self._write_reports(findings)
        return findings

    def _verify_auth_boundary(self, e: RequestEnvelope) -> list[VerificationFinding]:
        endpoint = normalize_endpoint(e.url)
        headers = _headers_for_replay(e.headers, keep_auth=True)
        ctrl = _request_once(e.method, e.url, headers, e.body)
        anon = _request_once(e.method, e.url, _anonymous_headers(e.headers), e.body)
        bad = _request_once(e.method, e.url, _bad_auth_headers(e.headers), e.body)
        ctrl.name, anon.name, bad.name = "authenticated_control", "anonymous", "bad_auth"
        ev = {x.name: asdict(x) for x in (ctrl, anon, bad)}
        if is_graphql_body(e.body):
            ev["graphql"] = _graphql_diag(e)
        if _same_private_body(anon, ctrl):
            finding = VerificationFinding("CONFIRMED", "auth_boundary", "high", endpoint, e.method, "anonymous response matched authenticated private response", 0.95, ev)
        elif _same_private_body(bad, ctrl):
            finding = VerificationFinding("CONFIRMED", "auth_boundary", "high", endpoint, e.method, "bad_auth response matched authenticated private response", 0.95, ev)
        elif ctrl.status == 200 and (anon.status in {401, 403, 404} or bad.status in {401, 403, 404}):
            finding = VerificationFinding("PROTECTED", "auth_boundary", "info", endpoint, e.method, "anonymous/bad_auth denied while authenticated control succeeded", 0.9, ev)
        else:
            finding = VerificationFinding("FALSE_POSITIVE", "auth_boundary", "info", endpoint, e.method, "no private anonymous/bad_auth access proven", 0.7, ev)
        self._save_evidence(finding)
        return [finding]

    def _verify_cross_user(self, e: RequestEnvelope, ids: dict[str, set[str]]) -> list[VerificationFinding]:
        role = e.role.value
        other = Role.VICTIM.value if role == Role.ATTACKER.value else Role.ATTACKER.value
        own_ids = set(ids.get(role, set()))
        other_ids = set(ids.get(other, set()))
        endpoint = normalize_endpoint(e.url)

        # Add body/response-local IDs. This is the key GraphQL fix: IDs are usually
        # inside variables/input/response, not in URL.
        own_ids.update(collect_entity_values(e.body, e.response_body))
        if not own_ids or not other_ids:
            return [VerificationFinding("SKIPPED", "ownership_read", "info", endpoint, e.method, "missing attacker/victim object identifiers for cross-user replay; inventory/semantic reports still generated", 0.7, _graphql_diag(e) if is_graphql_body(e.body) else {})]

        mutated_url, url_changed = _replace_url_ids(e.url, own_ids, other_ids)
        mutated_body, body_changed, replacements = replace_entity_values(e.body, own_ids, other_ids)

        if not url_changed and not body_changed:
            detail = "no accepted identifier was swappable in URL/body"
            if is_graphql_body(e.body):
                detail = "GraphQL read found, but no captured attacker/victim variable identifier could be safely swapped"
            return [VerificationFinding("SKIPPED", "ownership_read", "info", endpoint, e.method, detail, 0.7, _graphql_diag(e) if is_graphql_body(e.body) else {})]

        ctrl = _request_once(e.method, e.url, _headers_for_replay(e.headers, keep_auth=True), e.body)
        attack = _request_once(e.method, mutated_url, _headers_for_replay(e.headers, keep_auth=True), mutated_body)
        ctrl.name, attack.name = f"{role}_control", f"{role}_on_{other}"
        ev = {
            ctrl.name: asdict(ctrl),
            attack.name: asdict(attack),
            "mutation": {
                "original_url": e.url,
                "mutated_url": mutated_url,
                "url_changed": url_changed,
                "body_changed": body_changed,
                "replacements": replacements[:12],
            },
        }
        if is_graphql_body(e.body):
            ev["graphql"] = _graphql_diag(e)

        private_paths = sorted(set(ctrl.sensitive_paths + attack.sensitive_paths))
        if attack.status == 200 and attack.body_hash != ctrl.body_hash and private_paths and not is_public_reference_only(private_paths):
            finding = VerificationFinding("CONFIRMED", "ownership_read", "high", endpoint, e.method, f"{role} received different private response after swapping captured {other} GraphQL/entity identifiers", 0.88, ev)
        elif attack.status in {401, 403, 404}:
            finding = VerificationFinding("PROTECTED", "ownership_read", "info", endpoint, e.method, "cross-user object replay denied", 0.9, ev)
        elif attack.status == 200 and attack.body_hash == ctrl.body_hash:
            finding = VerificationFinding("PROTECTED", "ownership_read", "info", endpoint, e.method, "cross-user replay returned self-scoped or unchanged response", 0.75, ev)
        else:
            finding = VerificationFinding("FALSE_POSITIVE", "ownership_read", "info", endpoint, e.method, "cross-user replay did not prove victim-owned private access", 0.65, ev)
        self._save_evidence(finding)
        return [finding]

    def _save_evidence(self, f: VerificationFinding) -> None:
        name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", f"{f.verdict}_{f.category}_{f.method}_{f.endpoint}")[:140]
        path = self.evidence_dir / f"{int(time.time()*1000)}_{name}.json"
        path.write_text(json.dumps(asdict(f), ensure_ascii=False, indent=2), encoding="utf-8")

    def _write_reports(self, findings: list[VerificationFinding]) -> None:
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.verdict] = counts.get(f.verdict, 0) + 1
        md = ["# ALIS NEXUS — Active Verification Results", "", "Safe active verifier: read-only replay, GraphQL operation-aware query checks, cross-user variable/entity replay, anonymous/bad_auth checks.", "", "Also generated: `NO_MONEY_HUNTER.md` for empty-account surfaces, hidden JS/API routes, GraphQL reads, and business-logic proof paths.", "", "## Summary", ""]
        for k in ["CONFIRMED", "PROTECTED", "FALSE_POSITIVE", "SKIPPED"]:
            md.append(f"- {k}: {counts.get(k, 0)}")
        md += ["", "## Findings", ""]
        for i, f in enumerate(findings, 1):
            md.append(f"### {i}. [{f.verdict}] {f.category} — {f.method} {f.endpoint}")
            md.append(f"- severity: **{f.severity}**")
            md.append(f"- confidence: {f.confidence}")
            md.append(f"- reason: {f.reason}")
            if f.verdict == "CONFIRMED":
                md.append("- next: manually validate the saved evidence JSON before reporting.")
            md.append("")
        (self.report_dir / "NEXUS_VERIFIED.md").write_text("\n".join(md), encoding="utf-8")
        (self.report_dir / "NEXUS_VERIFIED.json").write_text(json.dumps([asdict(f) for f in findings], ensure_ascii=False, indent=2), encoding="utf-8")


def run_active_verify(input_dir: str | Path = "data/input", report_dir: str | Path = "data/reports", top: int = 20, min_score: int = 40) -> list[VerificationFinding]:
    return ActiveVerifier(input_dir=input_dir, report_dir=report_dir, top=top, min_score=min_score).run()
