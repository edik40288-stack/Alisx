from __future__ import annotations
import json, re
from typing import Any
from urllib.parse import urlparse, parse_qsl
from stage2_core.models import ResponseRecord
from .models import ObjectRef

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", re.I)
ID_KEY_RE = re.compile(r"(^id$|_id$|id$|uuid|guid|user|account|owner|tenant|org|organization|order|invoice|document|file|message|ticket|subscription|payment|address|profile|project|team)", re.I)
PRIVATE_KEY_RE = re.compile(r"email|phone|address|token|secret|owner|tenant|account|subscription|invoice|document|profile|role|permission|balance|payment", re.I)
TRUSTED_FIELD_RE = re.compile(r"isAdmin|admin|role|permission|access|ownerId|owner_id|accountId|account_id|tenantId|tenant_id|orgId|organizationId|isPaid|isVerified|price|amount|balance|status|state|plan", re.I)

def safe_json(text: str | None) -> Any:
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None

def flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out[key] = v
            out.update(flatten(v, key))
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:25]):
            out.update(flatten(item, f"{prefix}[{i}]" if prefix else f"[{i}]"))
    return out

def private_signal(resp: ResponseRecord | None) -> bool:
    if not resp or not resp.body_sample:
        return False
    body = resp.body_sample
    if len(body) < 16:
        return False
    data = safe_json(body)
    if data is not None:
        return any(PRIVATE_KEY_RE.search(k) for k in flatten(data))
    return bool(PRIVATE_KEY_RE.search(body))

def extract_objects(actor: str, endpoint_id: str, url: str, resp: ResponseRecord | None, limit: int = 300) -> list[ObjectRef]:
    refs: list[ObjectRef] = []
    seen: set[tuple[str, str]] = set()
    def add(kind: str, value: Any, key: str = ""):
        if value is None:
            return
        v = str(value).strip()
        if not v or len(v) > 500:
            return
        k = kind.lower().strip("._[]") or "id"
        ident = (k, v)
        if ident in seen or len(refs) >= limit:
            return
        seen.add(ident)
        refs.append(ObjectRef(actor=actor, kind=k, value=v, source_endpoint=endpoint_id, source_url=url, evidence_key=key))
    parsed = urlparse(url)
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if ID_KEY_RE.search(k) or UUID_RE.fullmatch(v or "") or re.fullmatch(r"\d{2,}", v or ""):
            add(k, v, "query:" + k)
    for part in parsed.path.split("/"):
        if UUID_RE.fullmatch(part) or re.fullmatch(r"\d{2,}", part or ""):
            add("path_id", part, "path")
    text = resp.body_sample if resp else ""
    data = safe_json(text)
    for key, value in flatten(data).items() if data is not None else []:
        leaf = key.split(".")[-1].replace("]", "")
        if isinstance(value, (str, int, float, bool)) and (ID_KEY_RE.search(leaf) or ID_KEY_RE.search(key) or PRIVATE_KEY_RE.search(key)):
            add(leaf, value, key)
    for u in UUID_RE.findall(text or ""):
        add("uuid", u, "body_uuid")
    return refs

def values_by_actor(refs: list[ObjectRef], actor: str) -> list[str]:
    values: list[str] = []
    priority = ["id", "user_id", "userid", "account_id", "accountid", "owner_id", "ownerid", "tenant_id", "tenantid", "org_id", "organization_id", "document_id", "order_id", "subscription_id", "payment_id", "uuid", "path_id"]
    for p in priority:
        for r in refs:
            if r.actor == actor and r.kind.lower() == p and r.value not in values:
                values.append(r.value)
    for r in refs:
        if r.actor == actor and r.value not in values:
            values.append(r.value)
    return values
