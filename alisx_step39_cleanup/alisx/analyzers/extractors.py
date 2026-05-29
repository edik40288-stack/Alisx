from __future__ import annotations
import re, json
from typing import Any, Iterable
from urllib.parse import urlparse, parse_qs
from alisx.core.models import BusinessObject, Role, RequestEnvelope

UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")

BAD_ENTITY_PREFIXES = ("data:image", "http://", "https://")
BAD_ENTITY_CONTAINS = ("base64", "static/", "chunk", ".png", ".jpg", ".svg", ".css", ".js")

def valid_entity_value(value: Any) -> bool:
    s = str(value or "")
    low = s.lower()
    if not s or len(s) > 120:
        return False
    if low.startswith(BAD_ENTITY_PREFIXES):
        return False
    if any(x in low for x in BAD_ENTITY_CONTAINS):
        return False
    if len(s) > 90 and not UUID.fullmatch(s):
        return False
    return True

KEY_HINTS = {
    "user": ["user", "userid", "user_id", "owner", "ownerid", "owner_id"],
    "account": ["account", "accountid", "account_id"],
    "wallet": ["wallet", "walletid", "wallet_id"],
    "transaction": ["transaction", "transactionid", "transaction_id", "txid", "tx_id"],
    "kyc": ["kyc", "verification", "document"],
    "affiliate": ["affiliate", "referral", "referralid", "referral_id"],
    "order": ["order", "orderid", "order_id", "invoice", "payment"],
    "session": ["session", "jti", "token"],
}

def flatten(obj: Any, prefix: str = "") -> Iterable[tuple[str, Any]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            yield from flatten(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:200]):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj

def guess_kind(path: str, value: str) -> str:
    p = path.lower()
    for kind, hints in KEY_HINTS.items():
        if any(h in p for h in hints):
            return kind
    if UUID.match(str(value)):
        return "uuid"
    return "scalar"

def extract_objects(env: RequestEnvelope) -> list[BusinessObject]:
    objs: list[BusinessObject] = []
    url = env.url
    parsed = urlparse(url)
    for m in UUID.findall(url):
        objs.append(BusinessObject(value=m, kind=guess_kind(parsed.path, m), owner_role=env.role, source=env.source, confidence=0.7, context={"path":"url"}))
    for k, vals in parse_qs(parsed.query).items():
        for v in vals:
            if (UUID.match(v) or k.lower().endswith("id")) and valid_entity_value(v):
                objs.append(BusinessObject(value=v, kind=guess_kind(k, v), owner_role=env.role, source=env.source, confidence=0.75, context={"path":f"query.{k}"}))
    for location, blob in [("request", env.body), ("response", env.response_body)]:
        if blob is None: continue
        if isinstance(blob, str):
            try: blob = json.loads(blob)
            except Exception: pass
        for p, v in flatten(blob):
            sv = str(v)
            if (UUID.match(sv) or p.lower().split(".")[-1].replace("_", "").endswith("id")) and valid_entity_value(sv):
                objs.append(BusinessObject(value=sv, kind=guess_kind(p, sv), owner_role=env.role, source=env.source, confidence=0.85 if location == "response" else 0.8, context={"path":p, "location":location}))
    # dedupe
    seen=set(); out=[]
    for o in objs:
        key=(o.value,o.kind,o.owner_role.value,o.context.get("path"))
        if key not in seen:
            seen.add(key); out.append(o)
    return out
