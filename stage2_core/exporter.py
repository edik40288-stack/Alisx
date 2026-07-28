from __future__ import annotations

import json
import shlex
import time
from pathlib import Path
from typing import Any

from .config import Stage2Config
from .models import RequestSpec, to_plain
from .util import append_jsonl, atomic_write_json, atomic_write_text, redact


def generate_curl(spec: RequestSpec, redact_secrets: bool = True, include_body_for_methods: list[str] | None = None) -> str:
    parts = ["curl", "-i", "-X", spec.method, shlex.quote(spec.url)]
    for k, v in spec.headers.items():
        value = "<redacted>" if redact_secrets and k.lower() in {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"} else v
        parts.extend(["-H", shlex.quote(f"{k}: {value}")])
    methods = set(include_body_for_methods or ["POST", "PUT", "PATCH", "DELETE"])
    if spec.body_text and spec.method.upper() in methods:
        parts.extend(["--data-raw", shlex.quote(spec.body_text)])
    return " ".join(parts)


class Stage2Exporter:
    def __init__(self, config: Stage2Config):
        self.config = config
        self.out = config.output_dir
        self.out.mkdir(parents=True, exist_ok=True)
        self.mutations_path = self.out / "mutations.jsonl"
        self.results_path = self.out / "results.jsonl"
        self.findings_path = self.out / "findings.jsonl"
        self.pocs_path = self.out / "poc.sh"
        self._pocs: list[str] = []

    def write_mutation(self, obj: Any) -> None:
        payload = to_plain(obj)
        append_jsonl(self.mutations_path, redact(payload) if self.config.redact_secrets else payload)

    def write_result(self, obj: Any) -> None:
        payload = to_plain(obj)
        append_jsonl(self.results_path, redact(payload) if self.config.redact_secrets else payload)

    def write_finding(self, obj: Any) -> None:
        payload = to_plain(obj)
        append_jsonl(self.findings_path, redact(payload) if self.config.redact_secrets else payload)

    def write_poc(self, finding_id: str, baseline: RequestSpec | None, mutated: RequestSpec | None) -> dict[str, Any] | None:
        if not self.config.generate_poc or not mutated:
            return None
        poc = {
            "finding_id": finding_id,
            "baseline_curl": generate_curl(baseline, self.config.redact_secrets, self.config.poc_include_body_for_methods) if baseline else "",
            "mutated_curl": generate_curl(mutated, self.config.redact_secrets, self.config.poc_include_body_for_methods),
        }
        self._pocs.append(f"\n# Finding {finding_id}\n" + (poc["baseline_curl"] + "\n" if poc["baseline_curl"] else "") + poc["mutated_curl"] + "\n")
        return poc

    def finalize(self, summary: dict[str, Any]) -> None:
        summary = dict(summary)
        summary["run_id"] = self.config.run_id
        summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        summary["mode"] = self.config.mode
        atomic_write_json(self.out / "summary.json", redact(summary) if self.config.redact_secrets else summary)
        if self._pocs:
            atomic_write_text(self.pocs_path, "#!/usr/bin/env bash\nset -euo pipefail\n" + "\n".join(self._pocs))
        report = ["# ALISX Stage 2 Report", "", f"Run ID: `{self.config.run_id}`", f"Mode: `{self.config.mode}`", f"Execution profile: `{self.config.execution_profile}`", "", "## Summary", ""]
        for k, v in summary.items():
            report.append(f"- **{k}**: `{v}`")
        report.extend(["", "## Files", "", "- `mutations.jsonl` — generated mutation plans", "- `results.jsonl` — baseline/mutation execution records", "- `findings.jsonl` — candidate findings requiring review", "- `summary.json` — machine-readable run summary"])
        if self._pocs:
            report.append("- `poc.sh` — redacted replay commands for candidate findings")
        atomic_write_text(self.out / "report.md", "\n".join(report) + "\n")
