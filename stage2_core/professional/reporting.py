from __future__ import annotations
import json, shlex
from pathlib import Path
from stage2_core.util import atomic_write_json, atomic_write_text, append_jsonl, redact
from .models import plain

def curl_line(method: str, url: str, headers: dict[str,str], body: str | None, redact_secrets: bool=True) -> str:
    h=headers
    if redact_secrets:
        h={k:("<redacted>" if k.lower() in {"cookie","authorization","x-csrf-token","x-xsrf-token"} else v) for k,v in headers.items()}
    parts=["curl", "-i", "-X", shlex.quote(method), shlex.quote(url)]
    for k,v in h.items():
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    if body:
        parts += ["--data-binary", shlex.quote(body)]
    return " ".join(parts)

def write_report(out: Path, summary: dict, findings: list[dict], redact_secrets: bool=True):
    lines=["# ALISX Professional Bug Bounty Team Engine v6", "", "## Summary", ""]
    for k,v in summary.items():
        lines.append(f"- **{k}**: `{v}`")
    lines += ["", "## Verified findings", ""]
    for f in findings:
        lines += [f"### {f.get('id')} — {f.get('type')}", "", f"- severity: `{f.get('severity')}`", f"- confidence: `{f.get('confidence')}`", f"- rule: {f.get('expected_rule')}", f"- signal: {f.get('signal')}", "", "```bash", f.get("poc", ""), "```", ""]
    atomic_write_text(out / "professional_report.md", "\n".join(lines)+"\n")
