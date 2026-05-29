from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_AUTH_HEADER_KEYS = {
    "cookie", "authorization", "x-csrf-token", "x-xsrf-token", "x-tenant-ctx",
    "x-remember-hint", "origin", "referer", "user-agent", "content-type",
    "accept", "accept-language", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
}

@dataclass
class CapturedEnvelope:
    url: str
    method: str
    role: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    source: str = "capture"
    status: int | None = None

    @property
    def origin_key(self) -> str:
        p = urlparse(self.url)
        return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""

    @property
    def path_key(self) -> str:
        p = urlparse(self.url)
        return p.path or "/"


class CanonicalEnvelopeResolver:
    """Recover missing replay envelopes instead of firing naked requests.

    The disease we are fixing is context loss: replay/baseline/cross-account
    builders must not emit `{headers:{}, body:null}` when capture, execution or
    mutation material already contains a usable actor/session/body envelope.
    """

    def __init__(self, captures: list[CapturedEnvelope] | None = None):
        self.captures = captures or []

    @classmethod
    def from_input_dirs(cls, *dirs: str | Path) -> "CanonicalEnvelopeResolver":
        captures: list[CapturedEnvelope] = []
        seen: set[str] = set()
        for d in dirs:
            root = Path(d)
            if not root.exists():
                continue
            for path in root.rglob("*.json"):
                if path.name.startswith("_"):
                    continue
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    continue
                env = cls._from_capture_json(data, str(path))
                if not env:
                    continue
                key = f"{env.role}|{env.method}|{env.url}|{path}"
                if key in seen:
                    continue
                seen.add(key)
                captures.append(env)
        return cls(captures)

    @staticmethod
    def _from_capture_json(data: Any, source: str) -> CapturedEnvelope | None:
        if not isinstance(data, dict):
            return None
        req = data.get("request") if isinstance(data.get("request"), dict) else data
        url = str(req.get("url") or req.get("endpoint") or "")
        method = str(req.get("method") or "GET").upper()
        if not url:
            return None
        role = str(data.get("capture_role") or req.get("role") or data.get("role") or "unknown")
        headers = _normalize_headers(req.get("headers"))
        body = req.get("body") if "body" in req else req.get("json") if "json" in req else req.get("post_data")
        status = None
        resp = data.get("response") if isinstance(data.get("response"), dict) else {}
        try:
            status = int(resp.get("status") or data.get("status") or req.get("status"))
        except Exception:
            status = None
        return CapturedEnvelope(url=url, method=method, role=role, headers=headers, body=body, source=source, status=status)

    def recover_baseline(self, *, candidate: dict[str, Any] | None, execution_result: dict[str, Any] | None, fallback: dict[str, Any] | None) -> dict[str, Any]:
        candidate = candidate if isinstance(candidate, dict) else {}
        execution_result = execution_result if isinstance(execution_result, dict) else {}
        fallback = fallback if isinstance(fallback, dict) else {}
        target = candidate.get("target") if isinstance(candidate.get("target"), dict) else {}
        guarded = execution_result.get("request") if isinstance(execution_result.get("request"), dict) else {}
        mutated = candidate.get("mutated_request") if isinstance(candidate.get("mutated_request"), dict) else {}
        has_declared_baseline = any(isinstance(x, dict) and x for x in (candidate.get("baseline_request"), candidate.get("original_request"), candidate.get("request"), guarded))
        declared = _first_dict(candidate.get("baseline_request"), candidate.get("original_request"), candidate.get("request"), guarded, fallback, mutated)
        if not has_declared_baseline and isinstance(mutated, dict) and declared:
            declared = copy.deepcopy(mutated)
            if not _body_missing(mutated):
                declared["body"] = _restore_original_mutated_body(candidate, mutated)
        url = str(declared.get("url") or declared.get("endpoint") or guarded.get("url") or guarded.get("endpoint") or mutated.get("url") or mutated.get("endpoint") or target.get("endpoint") or "")
        method = str(declared.get("method") or guarded.get("method") or mutated.get("method") or target.get("method") or "GET").upper()
        role = str(target.get("role") or declared.get("actor") or guarded.get("actor") or mutated.get("actor") or execution_result.get("required_actor") or "attacker")
        capture = self.find(url=url, method=method, role=role) or self.find_same_origin(url=url, role=role) or self.find_same_origin(url=url)
        out = copy.deepcopy(declared)
        if capture:
            out.setdefault("url", url or capture.url)
            out.setdefault("method", method or capture.method)
            out["headers"] = _merge_headers(capture.headers, guarded.get("headers"), mutated.get("headers"), declared.get("headers"))
            if _body_missing(out) and not _body_missing({"body": capture.body}):
                out["body"] = copy.deepcopy(capture.body)
        else:
            out["headers"] = _merge_headers(guarded.get("headers"), mutated.get("headers"), declared.get("headers"))
        if _body_missing(out):
            if not _body_missing(guarded):
                out["body"] = copy.deepcopy(guarded.get("body") if "body" in guarded else guarded.get("json"))
            elif not _body_missing(mutated):
                out["body"] = _restore_original_mutated_body(candidate, mutated)
        out.setdefault("url", url)
        out.setdefault("method", method)
        out.setdefault("actor", role)
        out["_recovery_source"] = "capture_or_execution_envelope_resolver"
        return out

    def recover_cross_account(self, *, mutation_spec: Any, actor_hint: str = "victim_or_peer") -> dict[str, Any] | None:
        if mutation_spec is None:
            return None
        url = str(getattr(mutation_spec, "url", "") or "")
        method = str(getattr(mutation_spec, "method", "GET") or "GET").upper()
        requested_role = _role_from_hint(actor_hint, fallback="victim" if str(getattr(mutation_spec, "actor", "")).lower().startswith("attacker") else "attacker")
        capture = self.find(url=url, method=method, role=requested_role) or self.find_same_origin(url=url, role=requested_role)
        headers = _normalize_headers(getattr(mutation_spec, "headers", {}) or {})
        if capture:
            headers = _merge_headers(capture.headers, headers)  # capture wins for auth/session headers
        return {
            "url": url,
            "method": method,
            "headers": headers,
            "body": copy.deepcopy(getattr(mutation_spec, "body", None)),
            "actor": requested_role,
            "source": "cross_account_recovered_from_paired_capture" if capture else "cross_account_no_paired_capture_fallback",
        }

    def find(self, *, url: str, method: str, role: str | None = None) -> CapturedEnvelope | None:
        method = method.upper()
        role_l = (role or "").lower()
        parsed = urlparse(url)
        path = parsed.path or "/"
        for strict_role in (True, False):
            for env in reversed(self.captures):
                if env.method != method:
                    continue
                ep = urlparse(env.url)
                if ep.netloc != parsed.netloc or (ep.path or "/") != path:
                    continue
                if strict_role and role_l and role_l not in env.role.lower():
                    continue
                if _has_auth(env.headers) or method == "GET":
                    return env
        return None

    def find_same_origin(self, *, url: str, role: str | None = None) -> CapturedEnvelope | None:
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
        role_l = (role or "").lower()
        for strict_role in (True, False):
            for env in reversed(self.captures):
                if origin and env.origin_key != origin:
                    continue
                if strict_role and role_l and role_l not in env.role.lower():
                    continue
                if _has_auth(env.headers):
                    return env
        return None


def _role_from_hint(hint: str, fallback: str = "victim") -> str:
    h = (hint or "").lower()
    if "victim" in h or "owner" in h:
        return "victim"
    if "peer" in h:
        return fallback
    if "attacker" in h:
        return "attacker"
    return fallback


def _normalize_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items() if k is not None and v is not None}


def _merge_headers(*items: Any) -> dict[str, str]:
    merged: dict[str, str] = {}
    for headers in items:
        for k, v in _normalize_headers(headers).items():
            # later headers win only for non-auth; auth/session comes from the most trusted left source
            if k in _AUTH_HEADER_KEYS and k in merged:
                continue
            merged[k] = v
    return merged


def _has_auth(headers: dict[str, str]) -> bool:
    h = _normalize_headers(headers)
    return bool(h.get("cookie") or h.get("authorization"))


def _first_dict(*items: Any) -> dict[str, Any]:
    for item in items:
        if isinstance(item, dict) and item:
            return copy.deepcopy(item)
    return {}


def _body_missing(req: dict[str, Any]) -> bool:
    return not isinstance(req, dict) or (("body" not in req or req.get("body") is None) and ("json" not in req or req.get("json") is None))


def _restore_original_mutated_body(candidate: dict[str, Any], mutated: dict[str, Any]) -> Any:
    body = copy.deepcopy(mutated.get("body") if "body" in mutated else mutated.get("json"))
    field_path = str(candidate.get("field_path") or ((candidate.get("evidence") or {}).get("field_path") if isinstance(candidate.get("evidence"), dict) else "") or "")
    original = candidate.get("original_value", candidate.get("original_preview"))
    if field_path and original is not None:
        _set_path(body, field_path, original)
    return body


def _set_path(obj: Any, dotted: str, value: Any) -> None:
    cur = obj
    parts = dotted.replace("[", ".").replace("]", "").split(".")
    for part in parts[:-1]:
        if part == "":
            continue
        if isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return
    last = parts[-1] if parts else ""
    if isinstance(cur, list) and last.isdigit() and int(last) < len(cur):
        cur[int(last)] = value
    elif isinstance(cur, dict) and last in cur:
        cur[last] = value
