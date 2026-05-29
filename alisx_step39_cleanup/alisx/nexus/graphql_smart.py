from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from typing import Any, Iterable

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
LONG_NUMBER_RE = re.compile(r"\b\d{5,}\b")
NODE_ID_RE = re.compile(r"\b(?:[A-Za-z0-9_-]{18,}|gid://[^\s\"']+)\b")
ID_KEY_RE = re.compile(r"(^id$|_id$|Id$|ID$|uuid|user|account|wallet|owner|customer|member|org|team|session|profile|affiliate|referral|transaction|invoice|billing|key|node|case|intent|approval|flow|resource|subject|binding|actor|template|scope|policy|permission|role|proof)")

QUERY_RE = re.compile(r"\b(query|mutation|subscription)\b(?:\s+([A-Za-z_][A-Za-z0-9_]*))?", re.I)


def _bad_entity_value(value: str) -> bool:
    low = value.lower()
    if low.startswith(("data:image", "http://", "https://")):
        return True
    if any(x in low for x in ("base64", "static/", "chunk", ".png", ".jpg", ".svg")):
        return True
    if len(value) > 90 and not UUID_RE.fullmatch(value):
        return True
    return False

@dataclass
class GraphQLOperation:
    is_graphql: bool
    kind: str
    name: str | None
    query: str | None
    variables: Any
    batched: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def coerce_json(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return value
    return value


def _operation_from_one(body: Any) -> GraphQLOperation:
    body = coerce_json(body)
    if not isinstance(body, dict):
        text = str(body or "")
        m = QUERY_RE.search(text)
        if m:
            return GraphQLOperation(True, m.group(1).lower(), m.group(2), text, None, False, "raw_query_string")
        return GraphQLOperation(False, "unknown", None, None, None, False, "body_not_graphql_object")
    query = body.get("query")
    variables = coerce_json(body.get("variables"))
    name = body.get("operationName") or body.get("operation_name")
    if not isinstance(query, str):
        # Some clients persist queries without sending the full query text.
        if "operationName" in body or "variables" in body or "extensions" in body:
            return GraphQLOperation(True, "query", str(name) if name else None, None, variables, False, "persisted_or_partial_graphql")
        return GraphQLOperation(False, "unknown", None, None, None, False, "missing_query")
    m = QUERY_RE.search(query)
    kind = m.group(1).lower() if m else "query"
    qname = name or (m.group(2) if m else None)
    return GraphQLOperation(True, kind, str(qname) if qname else None, query, variables, False, "parsed")


def describe_graphql(body: Any) -> GraphQLOperation:
    body = coerce_json(body)
    if isinstance(body, list):
        ops = [_operation_from_one(x) for x in body]
        gql = [x for x in ops if x.is_graphql]
        if not gql:
            return GraphQLOperation(False, "unknown", None, None, None, True, "batched_no_graphql")
        if any(x.kind in {"mutation", "subscription"} for x in gql):
            return GraphQLOperation(True, "mutation", ",".join([x.name or x.kind for x in gql[:5]]), None, [x.variables for x in gql], True, "batched_contains_mutation")
        return GraphQLOperation(True, "query", ",".join([x.name or "query" for x in gql[:5]]), None, [x.variables for x in gql], True, "batched_queries")
    return _operation_from_one(body)


def is_graphql_body(body: Any) -> bool:
    return describe_graphql(body).is_graphql


def is_safe_graphql_read(body: Any) -> bool:
    ops = iter_graphql_operations(body)
    if not ops:
        return False
    return all(operation_risk(op) == "read_safe" for op in ops)


def _walk(value: Any, path: str = "") -> Iterable[tuple[str, Any]]:
    value = coerce_json(value)
    if isinstance(value, dict):
        for k, v in value.items():
            p = f"{path}.{k}" if path else str(k)
            yield p, v
            yield from _walk(v, p)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            p = f"{path}[{i}]"
            yield p, v
            yield from _walk(v, p)


def collect_entity_values(*values: Any, only_contextual: bool = False) -> set[str]:
    """Collect candidate object identifiers from GraphQL variables/body/response.

    This is intentionally conservative: UUIDs, long numeric IDs and contextual ID-like values.
    It does not generate guessed IDs; it only reuses values already captured from authorized sessions.
    """
    out: set[str] = set()
    for value in values:
        text = json.dumps(coerce_json(value), default=str, ensure_ascii=False)
        if not only_contextual:
            out.update(UUID_RE.findall(text))
        for path, v in _walk(value):
            key = path.split(".")[-1].split("[")[0]
            if isinstance(v, (str, int)) and ID_KEY_RE.search(key):
                s = str(v)
                if len(s) >= 4 and not s.lower() in {"true", "false", "none", "null"}:
                    out.add(s)
            if isinstance(v, str) and not only_contextual:
                out.update(UUID_RE.findall(v))
                # Long numeric values in bodies are often account/order IDs; keep bounded.
                for m in LONG_NUMBER_RE.findall(v):
                    if len(m) <= 24:
                        out.add(m)
                for m in NODE_ID_RE.findall(v):
                    if len(m) <= 180 and not m.startswith("http"):
                        out.add(m)
    return {x for x in out if x and len(x) >= 4 and not _bad_entity_value(str(x))}


def replace_entity_values(value: Any, src: set[str], dst: set[str], *, max_replacements: int = 6) -> tuple[Any, bool, list[dict[str, str]]]:
    replacements: list[dict[str, str]] = []
    src_sorted = sorted(src, key=len, reverse=True)
    dst_sorted = sorted(dst, key=len, reverse=True)

    def repl(v: Any) -> tuple[Any, bool]:
        changed = False
        if len(replacements) >= max_replacements:
            return v, False
        if isinstance(v, str):
            out = v
            for s in src_sorted:
                if s not in out:
                    continue
                for d in dst_sorted:
                    if s == d:
                        continue
                    out = out.replace(s, d)
                    replacements.append({"from": s, "to": d})
                    changed = True
                    break
                if changed or len(replacements) >= max_replacements:
                    break
            return out, changed
        if isinstance(v, int):
            sv = str(v)
            if sv in src and dst_sorted and sv != dst_sorted[0] and len(replacements) < max_replacements:
                replacements.append({"from": sv, "to": dst_sorted[0]})
                try:
                    return int(dst_sorted[0]), True
                except Exception:
                    return dst_sorted[0], True
            return v, False
        if isinstance(v, list):
            arr = []
            for item in v:
                ni, ch = repl(item)
                changed = changed or ch
                arr.append(ni)
            return arr, changed
        if isinstance(v, dict):
            obj = {}
            for k, item in v.items():
                nk, ck = repl(k)
                ni, ci = repl(item)
                changed = changed or ck or ci
                obj[nk] = ni
            return obj, changed
        return v, False

    new_value, changed = repl(coerce_json(value))
    return new_value, changed, replacements



READ_OPERATION_NAME_HINTS = re.compile(r"(get|list|query|viewer|me|current|profile|account|wallet|session|security|balance|history|activity|search|find|fetch|load)", re.I)
WRITE_OPERATION_NAME_HINTS = re.compile(r"(create|update|delete|remove|withdraw|transfer|submit|verify|disable|enable|revoke|change|set|add|cancel|order|trade|buy|sell|mutation)", re.I)


def iter_graphql_operations(body: Any) -> list[GraphQLOperation]:
    """Return every operation in a GraphQL request body.

    Modern clients often batch requests or use persisted queries. The older verifier
    saw only one `/graphql` endpoint and skipped too much. This helper keeps the
    pipeline operation-aware without executing mutation bodies.
    """
    raw = coerce_json(body)
    if isinstance(raw, list):
        return [_operation_from_one(x) for x in raw if _operation_from_one(x).is_graphql]
    op = _operation_from_one(raw)
    return [op] if op.is_graphql else []


def operation_risk(op: GraphQLOperation) -> str:
    if not op.is_graphql:
        return "not_graphql"
    name = op.name or ""
    query = op.query or ""
    blob = f"{name} {query}".lower()
    if op.kind in {"mutation", "subscription"}:
        return "write_guarded"
    if WRITE_OPERATION_NAME_HINTS.search(blob):
        return "maybe_write_guarded"
    if op.kind == "query" or READ_OPERATION_NAME_HINTS.search(blob):
        return "read_safe"
    return "unknown_guarded"


def is_readish_graphql(body: Any) -> bool:
    ops = iter_graphql_operations(body)
    return bool(ops) and all(operation_risk(op) == "read_safe" for op in ops)


def operation_summary(body: Any) -> dict[str, Any]:
    ops = iter_graphql_operations(body)
    return {
        "count": len(ops),
        "batched": isinstance(coerce_json(body), list),
        "operations": [op.to_dict() | {"risk": operation_risk(op)} for op in ops[:20]],
        "entity_values": sorted(collect_entity_values(body))[:80],
        "fingerprints": [f"{op.kind}:{op.name or 'anonymous'}" for op in ops[:50]],
    }


def variables_only(body: Any) -> Any:
    raw = coerce_json(body)
    if isinstance(raw, list):
        return [coerce_json(x).get("variables") if isinstance(coerce_json(x), dict) else None for x in raw]
    if isinstance(raw, dict):
        return coerce_json(raw.get("variables"))
    return None


def graphql_fingerprint(body: Any) -> str:
    op = describe_graphql(body)
    return f"{op.kind}:{op.name or 'anonymous'}:{'batch' if op.batched else 'single'}"
