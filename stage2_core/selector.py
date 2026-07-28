from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse
from typing import Iterable

from .models import Endpoint


@dataclass(frozen=True)
class EndpointRank:
    endpoint_id: str
    score: int
    bucket: str
    reasons: list[str]


def _csv_lower(values: Iterable[str]) -> list[str]:
    return [str(x).strip().lower() for x in values if str(x).strip()]


def _role(ep: Endpoint) -> str:
    return str(ep.metadata.get("node_role") or ep.kind or "unknown").lower()


def _canonical_url(ep: Endpoint) -> str:
    return str(ep.metadata.get("canonical_url") or ep.raw_url or ep.path_template or "")


def _content_type(ep: Endpoint) -> str:
    return str(ep.content_type or ep.metadata.get("content_type") or "").lower()


def _path(url: str) -> str:
    return (urlparse(url).path or "").lower()


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _contains_any(text: str, keywords: Iterable[str]) -> list[str]:
    hits = []
    t = text.lower()
    for kw in _csv_lower(keywords):
        if kw and kw in t:
            hits.append(kw)
    return hits


def _is_graphql(ep: Endpoint, url: str) -> bool:
    return _role(ep) == "graphql_endpoint" or ep.kind == "graphql" or "graphql" in _path(url)


def _is_api_like(ep: Endpoint, url: str) -> bool:
    path = _path(url)
    return _role(ep) == "api_endpoint" or ep.kind == "api" or any(tok in path for tok in ("/api/", "/rest/", "/ajax/", "/rpc/", "/v1/", "/v2/", "/v3/"))


def _is_static_like(url: str, config) -> bool:
    path = _path(url)
    static_ext = tuple(str(x).lower().strip() for x in getattr(config, "selector_static_extensions", []) if str(x).strip())
    if static_ext and path.endswith(static_ext):
        return True
    h = _host(url)
    return bool(_contains_any(h, getattr(config, "selector_deprioritize_host_keywords", [])))


def _is_article_like(ep: Endpoint, url: str, config) -> bool:
    path = _path(url)
    if re.search(r"~a[0-9a-f]{6,}(?:/|$)", path):
        return True
    if re.search(r"/[0-9]{6,}(?:$|[/?#])", path):
        # Numeric article-id suffixes, common on publishing sites.
        return True
    if _contains_any(path, getattr(config, "selector_content_path_keywords", [])):
        return True
    return False


def score_endpoint(ep: Endpoint, config) -> EndpointRank:
    url = _canonical_url(ep)
    text = (url + " " + ep.path_template + " " + _role(ep) + " " + ep.kind + " " + _content_type(ep)).lower()
    method = ep.method.upper()
    role = _role(ep)
    ctype = _content_type(ep)
    score = 0
    reasons: list[str] = []

    if ep.validation_status == "confirmed":
        score += 80; reasons.append("confirmed:+80")
    elif ep.validation_status == "unconfirmed":
        score -= 40; reasons.append("unconfirmed:-40")

    if method not in {"GET", "HEAD", "OPTIONS"}:
        score += 650; reasons.append(f"state_method_{method}:+650")

    if _is_graphql(ep, url):
        score += 1000; reasons.append("graphql:+1000")
    elif _is_api_like(ep, url):
        score += 450; reasons.append("api_like:+450")

    if ep.kind == "form" or role == "form":
        if role == "app_page" and not _is_api_like(ep, url) and not _is_graphql(ep, url):
            score += 250; reasons.append("form_on_app_page:+250")
        else:
            score += 750; reasons.append("form:+750")

    if "json" in ctype:
        score += 300; reasons.append("json_content:+300")
    elif "html" in ctype:
        score -= 220; reasons.append("html_content:-220")

    param_count = len(ep.params)
    if param_count:
        bonus = min(240, param_count * 30)
        score += bonus; reasons.append(f"params_{param_count}:+{bonus}")

    priority_hits = _contains_any(text, getattr(config, "selector_priority_keywords", []))
    if priority_hits:
        bonus = min(400, 80 * len(priority_hits))
        score += bonus; reasons.append(f"priority_keywords({','.join(priority_hits[:5])}):+{bonus}")

    if _is_static_like(url, config):
        score -= 1200; reasons.append("static_or_adtech:-1200")
    if role in {"static_asset", "js_bundle"} or ep.kind == "asset":
        score -= 900; reasons.append("asset_role:-900")
    if role in {"auth_gateway", "auth_keepalive", "logout"}:
        score -= 300; reasons.append("auth_boundary:-300")

    if role == "app_page" and not _is_api_like(ep, url) and not _is_graphql(ep, url):
        score -= 350; reasons.append("plain_app_page:-350")
        if ep.kind == "form":
            penalty = int(getattr(config, "selector_app_page_form_penalty", 850))
            score -= penalty; reasons.append(f"app_page_form_penalty:-{penalty}")

    if _is_article_like(ep, url, config):
        penalty = int(getattr(config, "selector_article_penalty", 1200))
        score -= penalty; reasons.append(f"article_content:-{penalty}")

    depriority_hits = _contains_any(text, getattr(config, "selector_depriority_keywords", []))
    if depriority_hits:
        penalty = min(500, 70 * len(depriority_hits))
        score -= penalty; reasons.append(f"depriority_keywords({','.join(depriority_hits[:5])}):-{penalty}")

    if score >= 900:
        bucket = "critical_attack_surface"
    elif score >= 500:
        bucket = "strong_attack_surface"
    elif score >= 200:
        bucket = "weak_attack_surface"
    elif score >= 0:
        bucket = "low_signal"
    else:
        bucket = "noise"
    return EndpointRank(endpoint_id=ep.id, score=int(score), bucket=bucket, reasons=reasons)



def _similar_form_signature(ep: Endpoint) -> tuple | None:
    role = _role(ep)
    url = _canonical_url(ep)
    if not (ep.kind == "form" and role == "app_page" and not _is_api_like(ep, url) and not _is_graphql(ep, url)):
        return None
    param_names = tuple(sorted({(p.location, p.name.lower()) for p in ep.params}))
    if not param_names:
        return None
    return (ep.method.upper(), role, param_names)


def _dedupe_similar_form_targets(ranked: list[tuple[EndpointRank, Endpoint]], config) -> tuple[list[tuple[EndpointRank, Endpoint]], int]:
    if not bool(getattr(config, "selector_dedupe_similar_forms", True)):
        return ranked, 0
    max_keep = max(0, int(getattr(config, "selector_max_repeated_form_targets", 3)))
    counts: dict[tuple, int] = {}
    kept: list[tuple[EndpointRank, Endpoint]] = []
    dropped = 0
    for item in ranked:
        rank, ep = item
        sig = _similar_form_signature(ep)
        if sig is None:
            kept.append(item)
            continue
        c = counts.get(sig, 0)
        if c < max_keep:
            counts[sig] = c + 1
            kept.append(item)
        else:
            dropped += 1
            ep.metadata["stage2_selector_dropped_reason"] = "duplicate_app_page_form_signature"
    return kept, dropped

def rank_and_filter_endpoints(endpoints: list[Endpoint], config) -> tuple[list[Endpoint], dict]:
    if not getattr(config, "prioritize_security_targets", True):
        return endpoints, {"enabled": False, "input": len(endpoints), "output": len(endpoints)}
    ranked: list[tuple[EndpointRank, Endpoint]] = []
    for ep in endpoints:
        rank = score_endpoint(ep, config)
        ep.metadata["stage2_priority_score"] = rank.score
        ep.metadata["stage2_priority_bucket"] = rank.bucket
        ep.metadata["stage2_priority_reasons"] = rank.reasons
        ranked.append((rank, ep))
    ranked.sort(key=lambda item: item[0].score, reverse=True)
    min_score = int(getattr(config, "selector_min_score", -100000))
    skip_low = bool(getattr(config, "skip_low_value_endpoints", False))
    if skip_low:
        kept = [(r, e) for r, e in ranked if r.score >= min_score]
    else:
        kept = ranked
    kept, dedupe_dropped = _dedupe_similar_form_targets(kept, config)
    from collections import Counter
    buckets_in = Counter(r.bucket for r, _ in ranked)
    buckets_out = Counter(r.bucket for r, _ in kept)
    top = [{"endpoint_id": e.id, "method": e.method, "url": _canonical_url(e), "score": r.score, "bucket": r.bucket, "reasons": r.reasons[:8]} for r, e in kept[:25]]
    return [e for _, e in kept], {
        "enabled": True,
        "input": len(endpoints),
        "output": len(kept),
        "filtered_low_value": len(endpoints) - len(kept) - dedupe_dropped,
        "deduped_similar_forms": dedupe_dropped,
        "min_score": min_score,
        "skip_low_value": skip_low,
        "bucket_input": dict(buckets_in),
        "bucket_output": dict(buckets_out),
        "top_targets": top,
    }
