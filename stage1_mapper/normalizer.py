from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .schema_infer import UUID_RE

HASH_RE = re.compile(r"^[a-f0-9]{16,}$", re.I)
BASE64ISH_RE = re.compile(r"^[A-Za-z0-9_-]{24,}={0,2}$")
STATIC_QUERY_KEYS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid", "_", "cache", "ts", "t"}


def segment_placeholder(prev_segment: str, segment: str) -> str:
    prev = re.sub(r"[^a-zA-Z0-9]+", "_", prev_segment.strip("/")).strip("_").lower() or "id"
    if UUID_RE.match(segment):
        return "{uuid}"
    if segment.isdigit():
        return f"{{{prev}_id}}" if not prev.endswith("id") else f"{{{prev}}}"
    if HASH_RE.match(segment):
        return "{hash}"
    if BASE64ISH_RE.match(segment) and any(c.isdigit() for c in segment):
        return "{token}"
    return segment


def normalize_path(path: str) -> str:
    if not path or path == "/":
        return "/"
    parts = [p for p in path.split("/") if p]
    out: list[str] = []
    for i, segment in enumerate(parts):
        prev = out[-1] if out else (parts[i - 1] if i else "id")
        out.append(segment_placeholder(prev.strip("{}"), segment))
    return "/" + "/".join(out)


def canonical_query(query: str) -> str:
    pairs = []
    for key, val in parse_qsl(query, keep_blank_values=True):
        if key.lower() in STATIC_QUERY_KEYS:
            continue
        pairs.append((key, "{" + key + "}" if val else ""))
    return urlencode(sorted(dict(pairs).items()), doseq=True)


def normalize_url(url: str) -> str:
    parsed = urlparse(url)
    path = normalize_path(parsed.path)
    query = canonical_query(parsed.query)
    return urlunparse((parsed.scheme, parsed.netloc.lower(), path, "", query, ""))


def node_key(method: str, url: str, kind: str, graphql_operation: str | None = None) -> str:
    normalized = normalize_url(url)
    if graphql_operation:
        return f"{kind}:{method.upper()}:{normalized}:op={graphql_operation}"
    return f"{kind}:{method.upper()}:{normalized}"
