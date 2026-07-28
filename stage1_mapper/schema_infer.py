from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

from .models import ParamSpec, PayloadSchema

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
INT_RE = re.compile(r"^-?\d+$")
FLOAT_RE = re.compile(r"^-?\d+\.\d+$")
JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")


def infer_scalar_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "Boolean"
    if isinstance(value, int) and not isinstance(value, bool):
        return "Integer"
    if isinstance(value, float):
        return "Float"
    if isinstance(value, list):
        inner = sorted({infer_scalar_type(v) for v in value})
        return f"Array[{ '|'.join(inner) if inner else 'Any' }]"
    if isinstance(value, dict):
        return "Object"
    text = str(value)
    if UUID_RE.match(text):
        return "UUID"
    if JWT_RE.match(text):
        return "JWT"
    if text.lower() in {"true", "false"}:
        return "Boolean"
    if INT_RE.match(text):
        return "Integer"
    if FLOAT_RE.match(text):
        return "Float"
    return "String"


def path_schema(url: str) -> PayloadSchema:
    parsed = urlparse(url)
    params = []
    for name in PLACEHOLDER_RE.findall(parsed.path):
        ptype = "UUID" if name.lower() == "uuid" else ("String" if name.lower() in {"hash", "token"} else "Integer" if name.lower().endswith("id") or name.lower() == "id" else "String")
        params.append(ParamSpec(name=name, location="path", type=ptype, required=True, examples=[]))
    return PayloadSchema(content_type=None, params=params)


def query_schema(url: str) -> PayloadSchema:
    parsed = urlparse(url)
    params = []
    for key, val in parse_qsl(parsed.query, keep_blank_values=True):
        params.append(ParamSpec(name=key, location="query", type=infer_scalar_type(val), required=True, examples=[val], source="observed_query"))
    return PayloadSchema(content_type=None, params=params, raw_examples=[])


def _flatten_json_params(value: Any, prefix: str = "", *, depth: int = 0, max_depth: int = 8, seen: set[int] | None = None) -> list[ParamSpec]:
    """Return both full dotted paths and leaf aliases for nested JSON fields.

    Stage 2 benefits from dotted names (for precise builders), while the leaf
    aliases preserve backwards compatibility with existing mutation heuristics
    that look for role/id/email-like names directly.
    """
    if seen is None:
        seen = set()
    if depth > max_depth:
        return []
    params: list[ParamSpec] = []
    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in seen:
            return []
        seen.add(obj_id)
        for key, val in value.items():
            key_s = str(key)
            path = f"{prefix}.{key_s}" if prefix else key_s
            if isinstance(val, dict):
                params.append(ParamSpec(name=path, location="body", type="Object", required=True, examples=["Object"], source="observed_json_body_nested"))
                params.extend(_flatten_json_params(val, path, depth=depth + 1, max_depth=max_depth, seen=seen))
            elif isinstance(val, list):
                params.append(ParamSpec(name=path, location="body", type=infer_scalar_type(val), required=True, examples=["Array"], source="observed_json_body_nested"))
                first_obj = next((x for x in val if isinstance(x, dict)), None)
                if first_obj is not None:
                    params.extend(_flatten_json_params(first_obj, f"{path}[]", depth=depth + 1, max_depth=max_depth, seen=seen))
            else:
                ptype = infer_scalar_type(val)
                params.append(ParamSpec(name=path, location="body", type=ptype, required=True, examples=[val], source="observed_json_body_nested"))
                leaf = key_s
                if leaf != path:
                    params.append(ParamSpec(name=leaf, location="body", type=ptype, required=True, examples=[val], source="observed_json_body_leaf_alias"))
    elif isinstance(value, list):
        first_obj = next((x for x in value if isinstance(x, dict)), None)
        if first_obj is not None:
            params.extend(_flatten_json_params(first_obj, prefix + "[]" if prefix else "$body[]", depth=depth + 1, max_depth=max_depth, seen=seen))
        else:
            params.append(ParamSpec(name=prefix or "$body", location="body", type=infer_scalar_type(value), required=True, examples=["Array"], source="observed_json_body"))
    else:
        params.append(ParamSpec(name=prefix or "$body", location="body", type=infer_scalar_type(value), required=True, examples=[value], source="observed_json_body"))
    return params


def json_body_schema(raw: str | bytes | None, content_type: str | None = "application/json") -> PayloadSchema:
    if not raw:
        return PayloadSchema(content_type=content_type, requires_body_discovery=True)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="ignore")
    try:
        parsed = json.loads(raw)
    except Exception:
        return PayloadSchema(content_type=content_type, raw_examples=[raw[:1000]], requires_body_discovery=True)
    params = _flatten_json_params(parsed, max_depth=8)
    return PayloadSchema(content_type=content_type, params=params, raw_examples=[parsed])

def form_body_schema(raw: str | None, content_type: str | None = "application/x-www-form-urlencoded") -> PayloadSchema:
    params = []
    for key, val in parse_qsl(raw or "", keep_blank_values=True):
        params.append(ParamSpec(name=key, location="body", type=infer_scalar_type(val), required=True, examples=[val], source="observed_form_body"))
    return PayloadSchema(content_type=content_type, params=params, raw_examples=[])


def headers_schema(headers: dict[str, str]) -> PayloadSchema:
    important = ["authorization", "x-csrf-token", "x-xsrf-token", "x-requested-with", "content-type", "accept", "cookie"]
    params = []
    for key, val in headers.items():
        low = key.lower()
        if low in important or low.startswith("x-"):
            params.append(ParamSpec(name=key, location="header", type=infer_scalar_type(val), required=True, examples=["<present>" if low in {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"} else val], source="observed_header"))
    return PayloadSchema(content_type=None, params=params, raw_examples=[])


def merge_schemas(*schemas: PayloadSchema) -> PayloadSchema:
    base = PayloadSchema(content_type=None)
    for schema in schemas:
        base = base.merge(schema)
    return base
