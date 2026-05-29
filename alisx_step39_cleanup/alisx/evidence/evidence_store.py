from __future__ import annotations

import hashlib, json, re, time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SENSITIVE_HEADER_RE = re.compile(r"(?i)^(authorization|cookie|set-cookie|x-csrf-token|csrf|x-xsrf-token|x-api-key|api-key)$")
TOKEN_RE = re.compile(r"(?i)(bearer\s+)[a-z0-9._\-]+|((?:access|refresh)?token|api[_-]?key|authorization|csrf)(\"?\s*[:=]\s*\"?)[^\s\",;}]+")

def stable_evidence_id(seed: Any, prefix: str = "ev") -> str:
    raw = json.dumps(seed, sort_keys=True, ensure_ascii=False, default=str)
    return f"{prefix}_{hashlib.sha256(raw.encode()).hexdigest()[:24]}"

def sha256_bytes(value: Any) -> str:
    if value is None:
        value = ""
    if not isinstance(value, (bytes, bytearray)):
        value = str(value).encode("utf-8", errors="replace")
    return hashlib.sha256(bytes(value)).hexdigest()

def redact_sample(value: Any, limit: int = 1200) -> str:
    text = "" if value is None else str(value)
    text = TOKEN_RE.sub(lambda m: (m.group(1) + "<REDACTED>") if m.group(1) else (m.group(2) + m.group(3) + "<REDACTED>"), text)
    text = re.sub(r"(?i)(password|secret)(\"?\s*[:=]\s*\"?)[^\s\",;}]+", r"\1\2<REDACTED>", text)
    return text[:limit]

def split_headers(headers: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    public, private = {}, {}
    for k, v in (headers or {}).items():
        if SENSITIVE_HEADER_RE.match(str(k)):
            public[k] = "<PRIVATE_REF>"
            private[k] = v
        else:
            public[k] = v
    return public, private

@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    raw_request_ref: str = ""
    response_hash: str = ""
    request_hash: str = ""
    public: dict[str, Any] = field(default_factory=dict)
    private_ref: str = ""
    body_sample_redacted: str = ""
    role: str = "unknown"
    object_ids: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

class EvidenceStore:
    """Evidence store with hard public/private split and stable reference resolution."""
    def __init__(self, root_dir: str | Path = "evidence") -> None:
        self.root_dir = Path(root_dir)
        self.public_dir = self.root_dir / "public"
        self.private_dir = self.root_dir / "private"
        self.public_dir.mkdir(parents=True, exist_ok=True)
        self.private_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.root_dir / "EVIDENCE_INDEX.json"
        self.private_index_path = self.private_dir / "PRIVATE_EVIDENCE_INDEX.json"

    def add_execution_evidence(self, *, envelope: Any, result: Any, raw_request: Any = None, response_body: Any = None, private_payload: dict[str, Any] | None = None) -> EvidenceRecord:
        env = envelope if isinstance(envelope, dict) else getattr(envelope, "__dict__", {})
        res = result if isinstance(result, dict) else getattr(result, "__dict__", {})
        raw_ref = str(env.get("source_capture_id") or env.get("raw_ref") or env.get("canonical_ref") or res.get("raw_request_ref") or "")
        response_hash = str(res.get("body_hash") or res.get("response_hash") or sha256_bytes(response_body if response_body is not None else res.get("body") or ""))
        request_hash = sha256_bytes(raw_request if raw_request is not None else json.dumps(env, sort_keys=True, default=str))
        seed = {"raw_request_ref": raw_ref, "request_hash": request_hash, "response_hash": response_hash, "role": env.get("role"), "object_ids": env.get("object_ids") or []}
        evidence_id = stable_evidence_id(seed)
        pub_headers, priv_headers = split_headers(env.get("headers") if isinstance(env.get("headers"), dict) else {})
        public = {
            "evidence_id": evidence_id,
            "raw_request_ref": raw_ref,
            "method": env.get("method"),
            "url": env.get("url"),
            "target_host": env.get("target_host"),
            "role": env.get("role") or res.get("role") or "unknown",
            "status_code": res.get("status_code"),
            "headers": pub_headers,
            "object_ids": env.get("object_ids") or res.get("object_ids") or [],
            "body_sample_redacted": redact_sample(res.get("response_sample") or response_body or res.get("body") or ""),
            "response_hash": response_hash,
            "request_hash": request_hash,
            "private_ref": f"private/{evidence_id}.json",
        }
        private = {"headers": priv_headers, "cookies_ref": env.get("cookies_ref"), "body": env.get("body"), "raw_request": raw_request, "response_body": response_body, **(private_payload or {})}
        (self.public_dir / f"{evidence_id}.json").write_text(json.dumps(public, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        (self.private_dir / f"{evidence_id}.json").write_text(json.dumps(private, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        rec = EvidenceRecord(evidence_id=evidence_id, raw_request_ref=raw_ref, response_hash=response_hash, request_hash=request_hash, public=public, private_ref=public["private_ref"], body_sample_redacted=public["body_sample_redacted"], role=public["role"], object_ids=list(public["object_ids"] or []))
        self._update_index(rec)
        return rec

    def _update_index(self, rec: EvidenceRecord) -> None:
        index = self.index()
        index.setdefault("records", {})[rec.evidence_id] = rec.to_dict()
        records = index["records"]
        resolved = sum(1 for r in records.values() if r.get("raw_request_ref") and r.get("response_hash"))
        index["metrics"] = {"evidence_ref_resolution": round(resolved / max(1, len(records)), 4)}
        self.index_path.write_text(json.dumps(index, indent=2, ensure_ascii=False, default=str), encoding="utf-8")

    def index(self) -> dict[str, Any]:
        if self.index_path.exists():
            try: return json.loads(self.index_path.read_text(encoding="utf-8"))
            except Exception: pass
        return {"records": {}, "metrics": {"evidence_ref_resolution": 1.0}}

    def resolve(self, evidence_id: str) -> dict[str, Any] | None:
        path = self.public_dir / f"{evidence_id}.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
