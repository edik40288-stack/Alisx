from __future__ import annotations
import copy, json, re
from typing import Any
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from stage2_core.models import RequestSpec
from .corpus import ID_KEY_RE, TRUSTED_FIELD_RE

def drop_auth(headers: dict[str, str]) -> dict[str, str]:
    drops = {"cookie", "authorization", "x-csrf-token", "x-xsrf-token", "csrf-token", "x-requested-with"}
    return {k: v for k, v in headers.items() if k.lower() not in drops}

def set_actor_headers(base: RequestSpec, headers: dict[str, str]) -> RequestSpec:
    h = drop_auth(base.headers)
    h.update(headers)
    return RequestSpec(base.endpoint_id, base.method, base.url, h, base.body, base.body_text, base.content_type, list(base.notes))

def with_headers(base: RequestSpec, extra: dict[str, str], remove: list[str] | None = None) -> RequestSpec:
    rem = {x.lower() for x in (remove or [])}
    h = {k: v for k, v in base.headers.items() if k.lower() not in rem}
    h.update(extra)
    return RequestSpec(base.endpoint_id, base.method, base.url, h, base.body, base.body_text, base.content_type, list(base.notes))

def with_method(base: RequestSpec, method: str) -> RequestSpec:
    return RequestSpec(base.endpoint_id, method.upper(), base.url, dict(base.headers), base.body, base.body_text, base.content_type, list(base.notes))

def replace_url_values(url: str, values: list[str], max_changes: int = 20) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    for i, (k, v) in enumerate(pairs):
        if ID_KEY_RE.search(k) or re.fullmatch(r"\d{2,}", v or "") or re.fullmatch(r"[0-9a-f-]{16,}", v or "", re.I):
            for nv in values:
                if str(nv) != str(v):
                    new = list(pairs); new[i] = (k, str(nv))
                    out.append((f"query:{k}", str(v), urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(new), ""))))
                    break
        if len(out) >= max_changes: return out
    parts = parsed.path.split("/")
    for idx, part in enumerate(parts):
        if re.fullmatch(r"\d{2,}", part or "") or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27,}", part or "", re.I):
            for nv in values:
                if str(nv) != str(part):
                    p2 = list(parts); p2[idx] = str(nv)
                    out.append(("path:id", part, urlunparse((parsed.scheme, parsed.netloc, "/".join(p2), "", parsed.query, ""))))
                    break
        if len(out) >= max_changes: return out
    return out

def safe_json(text: str | None) -> Any:
    if not text:
        return None
    try: return json.loads(text)
    except Exception: return None

def mutate_json_id_values(body_text: str | None, values: list[str], max_changes: int = 20) -> list[tuple[str, Any, Any, str]]:
    body = safe_json(body_text)
    if not isinstance(body, (dict, list)):
        return []
    out: list[tuple[str, Any, Any, str]] = []
    def set_path(obj: Any, path: list[Any], val: Any) -> Any:
        n = copy.deepcopy(obj)
        cur = n
        for p in path[:-1]:
            cur = cur[p]
        cur[path[-1]] = val
        return n
    def walk(obj: Any, path: list[Any], label: str):
        if len(out) >= max_changes: return
        if isinstance(obj, dict):
            for k, v in obj.items():
                lab = f"{label}.{k}" if label else str(k)
                if isinstance(v, (str, int)) and ID_KEY_RE.search(str(k)):
                    for nv in values:
                        if str(nv) != str(v):
                            mutated = set_path(body, path + [k], nv)
                            out.append((lab, v, nv, json.dumps(mutated, ensure_ascii=False)))
                            break
                walk(v, path + [k], lab)
        elif isinstance(obj, list):
            for i, item in enumerate(obj[:10]):
                walk(item, path + [i], f"{label}[{i}]")
    walk(body, [], "")
    return out

def mutate_trusted_fields(body_text: str | None, fields: list[str]) -> list[tuple[str, str, str]]:
    body = safe_json(body_text)
    if not isinstance(body, dict):
        body = {}
    out=[]
    for f in fields:
        o=dict(body); o[f]=trusted_value(f)
        out.append((f, str(o[f]), json.dumps(o, ensure_ascii=False)))
    return out

def trusted_value(field: str) -> Any:
    f = field.lower()
    if "admin" in f or "verified" in f or "paid" in f: return True
    if "role" in f or "access" in f or "permission" in f: return "admin"
    if "price" in f or "amount" in f or "balance" in f: return 0
    if "status" in f or "state" in f or "plan" in f: return "active"
    if "tenant" in f or "account" in f or "owner" in f: return "alisx_foreign_probe"
    return "alisx_probe"

def duplicate_first_query_param(url: str, value: str = "admin") -> str | None:
    parsed = urlparse(url); pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if not pairs: return None
    pairs.append((pairs[0][0], value))
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(pairs), ""))
