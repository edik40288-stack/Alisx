from __future__ import annotations
import json
from pathlib import Path
from typing import Any
from alisx.core.models import RequestEnvelope, Role

def role_from_text(text: str) -> Role:
    t = text.lower()
    if "victim" in t: return Role.VICTIM
    if "attacker" in t or "kraeved" in t: return Role.ATTACKER
    return Role.UNKNOWN

def load_json_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8", errors="ignore"))

def parse_envelope(path: Path) -> RequestEnvelope | None:
    try:
        raw = load_json_file(path)
    except Exception:
        return None
    role = role_from_text(path.name)
    if isinstance(raw, dict):
        role = Role(raw.get("capture_role", role.value)) if raw.get("capture_role") in Role._value2member_map_ else role
        req = raw.get("request", raw)
        res = raw.get("response", {}) if isinstance(raw.get("response"), dict) else {}
        url = req.get("url") or raw.get("url")
        method = (req.get("method") or raw.get("method") or "GET").upper()
        if not url: return None
        body = req.get("body")
        if isinstance(body, str):
            try: body = json.loads(body)
            except Exception: pass
        rb = res.get("body") or raw.get("response_body") or raw.get("body")
        if isinstance(rb, str):
            try: rb = json.loads(rb)
            except Exception: pass
        return RequestEnvelope(
            source=str(path), role=role, url=url, method=method,
            headers=req.get("headers", {}) or {}, body=body,
            status=res.get("status") or raw.get("status"), response_body=rb,
            captured_at=raw.get("captured_at") or raw.get("saved_at"),
        )
    return None

def load_dir(input_dir: str | Path) -> list[RequestEnvelope]:
    root = Path(input_dir)
    envs=[]
    for p in root.rglob("*.json"):
        env = parse_envelope(p)
        if env: envs.append(env)
    return envs
