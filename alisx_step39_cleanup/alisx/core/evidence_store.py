from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

EMAIL_RE = re.compile(r"([a-z0-9._%+\-])([a-z0-9._%+\-]*)(@[a-z0-9.\-]+\.[a-z]{2,})", re.IGNORECASE)


def sha256_text(value: str | bytes) -> str:
    raw = value if isinstance(value, bytes) else value.encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()


def redact_text(value: Any, *, mask_emails: bool = True) -> str:
    text = "" if value is None else str(value)
    text = re.sub(r"(?i)bearer\s+[a-z0-9._\-]+", "Bearer <REDACTED_TOKEN>", text)
    text = re.sub(r"(?i)(token|access_token|refresh_token|api[_-]?key|authorization)(\"?\s*[:=]\s*\"?)[^\s\",;}]+", r"\1\2<REDACTED_TOKEN>", text)
    text = re.sub(r"(?i)(cookie|set-cookie)(\"?\s*[:=]\s*\"?)[^\n\r]+", r"\1\2<REDACTED_COOKIE>", text)
    if mask_emails:
        text = EMAIL_RE.sub(lambda m: f"{m.group(1)}***{m.group(3)}", text)
    return text


def redact_mapping(data: dict[str, Any], *, mask_emails: bool = True) -> dict[str, Any]:
    redacted: dict[str, Any] = {}
    for key, value in (data or {}).items():
        lower = str(key).lower()
        if "cookie" in lower:
            redacted[key] = "<REDACTED_COOKIE>"
        elif any(marker in lower for marker in ("token", "authorization", "api-key", "apikey", "secret")):
            redacted[key] = "<REDACTED_TOKEN>"
        elif isinstance(value, dict):
            redacted[key] = redact_mapping(value, mask_emails=mask_emails)
        elif isinstance(value, list):
            redacted[key] = [redact_mapping(v, mask_emails=mask_emails) if isinstance(v, dict) else redact_text(v, mask_emails=mask_emails) for v in value]
        elif isinstance(value, str):
            redacted[key] = redact_text(value, mask_emails=mask_emails)
        else:
            redacted[key] = value
    return redacted


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    request_metadata: dict[str, Any] = field(default_factory=dict)
    response_metadata: dict[str, Any] = field(default_factory=dict)
    hashes: dict[str, str] = field(default_factory=dict)
    redacted_body_sample: str = ""
    full_local_body_path: str | None = None
    screenshots_metadata: list[dict[str, Any]] = field(default_factory=list)
    replay_attempt_ids: list[str] = field(default_factory=list)
    role_information: dict[str, Any] = field(default_factory=dict)
    timestamps: dict[str, float] = field(default_factory=dict)
    owner_markers: list[str] = field(default_factory=list)
    private_markers: list[str] = field(default_factory=list)
    capability_markers: list[str] = field(default_factory=list)
    private: bool = False
    source: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EvidenceStore:
    """Canonical evidence writer with legacy-writer compatibility.

    Public records contain redacted samples and metadata only. Full body capture is
    written locally only when full_authorized_mode=True.
    """

    def __init__(self, root_dir: str | Path = "evidence", *, full_authorized_mode: bool = False, mask_emails: bool = True) -> None:
        self.root_dir = Path(root_dir)
        self.full_authorized_mode = bool(full_authorized_mode)
        self.mask_emails = mask_emails
        self.public_dir = self.root_dir / "public"
        self.private_dir = self.root_dir / "private"
        self.public_dir.mkdir(parents=True, exist_ok=True)
        self.private_dir.mkdir(parents=True, exist_ok=True)

    def add_record(
        self,
        *,
        request_metadata: dict[str, Any] | None = None,
        response_metadata: dict[str, Any] | None = None,
        request_body: Any = "",
        response_body: Any = "",
        screenshots_metadata: list[dict[str, Any]] | None = None,
        replay_attempt_ids: list[str] | None = None,
        role_information: dict[str, Any] | None = None,
        owner_markers: list[str] | None = None,
        private_markers: list[str] | None = None,
        capability_markers: list[str] | None = None,
        source: str = "unknown",
        private: bool = False,
    ) -> EvidenceRecord:
        request_text = "" if request_body is None else str(request_body)
        response_text = "" if response_body is None else str(response_body)
        seed = {
            "request": request_metadata or {},
            "response": response_metadata or {},
            "request_hash": sha256_text(request_text),
            "response_hash": sha256_text(response_text),
            "source": source,
            "time_bucket": int(time.time() * 1000),
        }
        evidence_id = "ev_" + hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:24]

        full_local_body_path = None
        if self.full_authorized_mode and (request_text or response_text):
            full_path = self.private_dir / f"{evidence_id}.body.json"
            full_path.write_text(json.dumps({"request_body": request_text, "response_body": response_text}, ensure_ascii=False, indent=2), encoding="utf-8")
            full_local_body_path = str(full_path)

        redacted_sample = redact_text((request_text + "\n" + response_text)[:4000], mask_emails=self.mask_emails)
        record = EvidenceRecord(
            evidence_id=evidence_id,
            request_metadata=redact_mapping(request_metadata or {}, mask_emails=self.mask_emails),
            response_metadata=redact_mapping(response_metadata or {}, mask_emails=self.mask_emails),
            hashes={"request_body_sha256": sha256_text(request_text), "response_body_sha256": sha256_text(response_text)},
            redacted_body_sample=redacted_sample,
            full_local_body_path=full_local_body_path,
            screenshots_metadata=screenshots_metadata or [],
            replay_attempt_ids=replay_attempt_ids or [],
            role_information=role_information or {},
            timestamps={"created_at": time.time()},
            owner_markers=owner_markers or [],
            private_markers=private_markers or [],
            capability_markers=capability_markers or [],
            private=private,
            source=source,
        )
        self.write_record(record)
        return record

    def _public_record_dict(self, record: EvidenceRecord) -> dict[str, Any]:
        """Return the public evidence record.

        Public evidence is intentionally path-blind: even when full local body
        capture is authorized, the private body file path is not written to the
        public JSON. The path is kept only in the private index.
        """
        data = record.to_dict()
        data.pop("full_local_body_path", None)
        return data

    def _private_index_path(self) -> Path:
        return self.private_dir / "private_evidence_index.json"

    def _append_private_index(self, record: EvidenceRecord) -> None:
        if not record.full_local_body_path:
            return
        index_path = self._private_index_path()
        try:
            index = json.loads(index_path.read_text(encoding="utf-8")) if index_path.exists() else {}
        except json.JSONDecodeError:
            index = {}
        entries = index.setdefault("entries", {})
        entries[record.evidence_id] = {
            "evidence_id": record.evidence_id,
            "full_local_body_path": record.full_local_body_path,
            "created_at": record.timestamps.get("created_at"),
            "source": record.source,
            "private": True,
        }
        index_path.write_text(json.dumps(index, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    def write_record(self, record: EvidenceRecord) -> Path:
        path = self.public_dir / f"{record.evidence_id}.json"
        path.write_text(json.dumps(self._public_record_dict(record), ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        self._append_private_index(record)
        return path

    def read_record(self, evidence_id: str) -> EvidenceRecord:
        path = self.public_dir / f"{evidence_id}.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        return EvidenceRecord(**data)

    def write_legacy_artifact(self, name: str, payload: dict[str, Any]) -> EvidenceRecord:
        return self.add_record(
            request_metadata=payload.get("request_metadata") or payload.get("request") or {},
            response_metadata=payload.get("response_metadata") or payload.get("response") or {},
            request_body=payload.get("request_body") or payload.get("body") or "",
            response_body=payload.get("response_body") or payload.get("observed_body") or "",
            screenshots_metadata=payload.get("screenshots_metadata") or payload.get("screenshots") or [],
            replay_attempt_ids=payload.get("replay_attempt_ids") or [],
            role_information=payload.get("role_information") or payload.get("roles") or {},
            owner_markers=payload.get("owner_markers") or [],
            private_markers=payload.get("private_markers") or [],
            capability_markers=payload.get("capability_markers") or [],
            source=f"legacy:{name}",
            private=bool(payload.get("private", False)),
        )

    def private_index_view(self) -> dict[str, Any]:
        path = self._private_index_path()
        if not path.exists():
            return {"entries": {}}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {"entries": {}}

    def public_report_view(self, evidence_id: str) -> dict[str, Any]:
        record = self.read_record(evidence_id).to_dict()
        record.pop("full_local_body_path", None)
        record["request_metadata"] = redact_mapping(record.get("request_metadata") or {}, mask_emails=self.mask_emails)
        record["response_metadata"] = redact_mapping(record.get("response_metadata") or {}, mask_emails=self.mask_emails)
        record["redacted_body_sample"] = redact_text(record.get("redacted_body_sample", ""), mask_emails=self.mask_emails)
        return record
