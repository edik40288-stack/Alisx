from __future__ import annotations
import json
from pathlib import Path
from stage2_core.config import Stage2Config
from stage2_core.env import env_str
from .models import ActorProfile


def _headers_from_session(path: str, role: str) -> dict[str, str]:
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    cookies = []
    for c in data.get("cookies", []) if isinstance(data, dict) else []:
        name = c.get("name"); value = c.get("value")
        if name and value is not None:
            cookies.append(f"{name}={value}")
    headers = {}
    if cookies:
        headers["Cookie"] = "; ".join(cookies)
    # Common storage token extraction, conservative but useful for recorded accounts.
    for key in ["authorization", "Authorization", "access_token", "token", "jwt"]:
        val = data.get(key) if isinstance(data, dict) else None
        if val and "Authorization" not in headers:
            headers["Authorization"] = str(val if str(val).lower().startswith("bearer ") else "Bearer " + str(val))
    return headers


def load_professional_actors(config: Stage2Config) -> list[ActorProfile]:
    paths = {
        "A": env_str("ALISX_PRO_SESSION_A_PATH", str(config.session_state_path or "")),
        "B": env_str("ALISX_PRO_SESSION_B_PATH", ""),
        "LOW": env_str("ALISX_PRO_SESSION_LOW_PATH", ""),
    }
    roles = {"A": "primary", "B": "peer", "LOW": "low_role"}
    actors: list[ActorProfile] = []
    for name, path in paths.items():
        headers = _headers_from_session(path, roles[name])
        if headers or name == "A":
            actors.append(ActorProfile(name=name, headers=headers, session_path=path, role=roles[name]))
    actors.append(ActorProfile(name="NO_AUTH", headers={}, role="unauthenticated"))
    return actors
