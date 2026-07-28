from __future__ import annotations
import re
from urllib.parse import urlparse
from stage2_core.models import Endpoint
from .models import AttackTarget

API_RE = re.compile(r"/(api|graphql|rest|v\d+|account|user|profile|settings|subscription|billing|payment|checkout|order|invoice|document|file|upload|admin|organization|tenant|team|message|ticket|cart|address)(/|$)", re.I)
LOW_VALUE_RE = re.compile(r"/(news|nieuws|sport|show|video|podcast|article|tag|category|zoeken|search|quiz|weather|weer|tv-gids|advert|ads|gtm|static|image|images|css|js)(/|$)", re.I)
STATIC_EXT_RE = re.compile(r"\.(png|jpg|jpeg|gif|webp|svg|ico|css|js|map|woff|woff2|ttf|mp4|m3u8|pdf)(\?|$)", re.I)
AUTH_RE = re.compile(r"login|logout|signin|sso|oauth|callback|session", re.I)
STATE_RE = re.compile(r"create|update|edit|delete|remove|cancel|refund|pay|checkout|submit|upload|change|set|approve|verify", re.I)

def endpoint_role(ep: Endpoint) -> tuple[str, list[str]]:
    url = ep.raw_url or ""
    path = urlparse(url).path.lower()
    kind = (ep.kind or "").lower()
    reasons: list[str] = []
    if kind == "graphql" or "/graphql" in path:
        reasons.append("graphql")
        return "graphql", reasons
    if STATIC_EXT_RE.search(url):
        reasons.append("static_ext")
        return "static", reasons
    if AUTH_RE.search(url):
        reasons.append("auth_boundary")
        return "auth_boundary", reasons
    if API_RE.search(path):
        reasons.append("api_semantic_path")
        return "api", reasons
    if ep.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        reasons.append("state_changing_method")
        return "action", reasons
    if LOW_VALUE_RE.search(path):
        reasons.append("low_value_content")
        return "content", reasons
    return "page", reasons

def score_endpoint(ep: Endpoint) -> AttackTarget:
    role, reasons = endpoint_role(ep)
    method = ep.method.upper()
    url = ep.raw_url
    score = 0
    if role == "graphql": score += 100
    if role == "api": score += 85
    if role == "action": score += 75
    if role == "auth_boundary": score += 20
    if role == "page": score += 15
    if role in {"static", "content"}: score -= 90
    if isinstance(ep.metadata, dict) and ep.metadata.get("source") == "recorded_workflow":
        score += 55; reasons.append("recorded_real_workflow")
        rr = ep.metadata.get("recorded_response") if isinstance(ep.metadata.get("recorded_response"), dict) else {}
        if rr.get("body_sample"):
            score += 20; reasons.append("recorded_response_body")
    if method in {"POST", "PUT", "PATCH", "DELETE"}: score += 25
    if STATE_RE.search(url): score += 20; reasons.append("state_keyword")
    if re.search(r"(user|account|tenant|org|document|order|invoice|subscription|payment|role|admin|profile|settings|upload|file)", url, re.I):
        score += 35; reasons.append("sensitive_object_keyword")
    if re.search(r"\b(id|uuid|user_id|account_id|tenant_id|org_id)=", url, re.I):
        score += 25; reasons.append("id_query")
    if (ep.validation_status or "").lower() == "confirmed":
        score += 20; reasons.append("confirmed")
    return AttackTarget(endpoint_id=ep.id, method=method, url=url, kind=ep.kind, score=score, role=role, reasons=reasons)

def select_targets(endpoints: list[Endpoint], min_score: int, limit: int) -> tuple[list[Endpoint], list[AttackTarget]]:
    scored = [score_endpoint(ep) for ep in endpoints]
    scored.sort(key=lambda s: (-s.score, s.url))
    by_id = {ep.id: ep for ep in endpoints}
    selected_scores = [s for s in scored if s.score >= min_score and s.role not in {"static", "content"}]
    selected = [by_id[s.endpoint_id] for s in selected_scores[:limit] if s.endpoint_id in by_id]
    return selected, scored
