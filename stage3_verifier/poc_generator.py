from __future__ import annotations

import json
import shlex
from typing import Any

from .models import RequestSpec

SENSITIVE = ("authorization", "cookie", "token", "secret", "csrf", "xsrf")


class PoCGenerator:
    def __init__(self, include_secrets: bool = False, max_size_kb: int = 100):
        self.include_secrets = include_secrets
        self.max_bytes = max_size_kb * 1024

    def generate_all(self, chain: list[RequestSpec], session_secrets: dict[str, Any]) -> dict[str, str]:
        return {
            "curl": self._limit(self.generate_curl(chain, session_secrets)),
            "python": self._limit(self.generate_python(chain)),
            "bash": self._limit(self.generate_bash(chain, session_secrets)),
            "har": self._limit(self.generate_har(chain)),
        }

    def generate_curl(self, chain: list[RequestSpec], session_secrets: dict[str, Any] | None = None) -> str:
        lines = ["#!/usr/bin/env bash", "set -euo pipefail", ""]
        for idx, req in enumerate(chain, 1):
            lines.append(f"# Step {idx}: {req.label}")
            cmd = ["curl", "-i", "-sS", "-X", req.method, req.url]
            for k, v in (req.headers or {}).items():
                vv = self._redact(k, str(v))
                cmd += ["-H", f"{k}: {vv}"]
            if req.cookies:
                cookie_str = "; ".join(f"{k}={self._redact(k, str(v))}" for k, v in req.cookies.items())
                cmd += ["-H", f"Cookie: {cookie_str}"]
            if req.json_body is not None:
                cmd += ["-H", "Content-Type: application/json", "--data", json.dumps(req.json_body, ensure_ascii=False)]
            elif req.data is not None:
                cmd += ["--data", json.dumps(req.data, ensure_ascii=False) if isinstance(req.data, (dict, list)) else str(req.data)]
            elif req.raw_body is not None:
                cmd += ["--data", req.raw_body.decode() if isinstance(req.raw_body, bytes) else str(req.raw_body)]
            lines.append(" \\\n  ".join(shlex.quote(x) for x in cmd))
            lines.append("")
        return "\n".join(lines)

    def generate_python(self, chain: list[RequestSpec]) -> str:
        body = ["#!/usr/bin/env python3", "import requests", "", "s = requests.Session()", ""]
        for idx, req in enumerate(chain, 1):
            body.append(f"# Step {idx}: {req.label}")
            headers = {k: self._redact(k, str(v)) for k, v in req.headers.items()}
            cookies = {k: self._redact(k, str(v)) for k, v in req.cookies.items()}
            body.append(f"resp = s.request({req.method!r}, {req.url!r}, headers={headers!r}, cookies={cookies!r}, json={req.json_body!r}, data={req.data if req.data is not None else req.raw_body!r})")
            body.append("print(resp.status_code, resp.text[:500])")
            body.append("")
        return "\n".join(body)

    def generate_bash(self, chain: list[RequestSpec], session_secrets: dict[str, Any] | None = None) -> str:
        text = self.generate_curl(chain, session_secrets)
        return text.replace("curl -i", "curl -i -c cookies.txt -b cookies.txt")

    def generate_har(self, chain: list[RequestSpec]) -> str:
        entries = []
        for req in chain:
            headers = [{"name": k, "value": self._redact(k, str(v))} for k, v in req.headers.items()]
            entries.append({
                "startedDateTime": "1970-01-01T00:00:00.000Z",
                "time": 0,
                "request": {"method": req.method, "url": req.url, "httpVersion": "HTTP/1.1", "headers": headers, "queryString": [], "cookies": []},
                "response": {"status": 0, "statusText": "", "httpVersion": "HTTP/1.1", "headers": [], "cookies": [], "content": {"size": 0, "mimeType": "text/plain"}},
            })
        return json.dumps({"log": {"version": "1.2", "creator": {"name": "alisx-stage3", "version": "0.1.0"}, "entries": entries}}, indent=2)

    def _redact(self, key: str, value: str) -> str:
        if self.include_secrets:
            return value
        if any(part in key.lower() for part in SENSITIVE):
            return "<REDACTED>"
        return value

    def _limit(self, content: str) -> str:
        b = content.encode("utf-8")
        if len(b) <= self.max_bytes:
            return content
        return b[: self.max_bytes].decode("utf-8", errors="ignore") + "\n# <truncated by ALISX_STAGE3_MAX_POC_SIZE_KB>\n"
