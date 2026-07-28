from __future__ import annotations

from .models import ConfirmedBug, FalsePositive, UncertainFinding


def generate_report(confirmed_bugs: list[ConfirmedBug], false_positives: list[FalsePositive], uncertain: list[UncertainFinding], stats: dict) -> str:
    lines = [
        "# ALISX Stage 3 Verification Report",
        "",
        "## Summary",
        f"- Confirmed bugs: {len(confirmed_bugs)}",
        f"- False positives: {len(false_positives)}",
        f"- Uncertain: {len(uncertain)}",
        f"- Replayed findings: {stats.get('replayed_findings', 0)}",
        f"- Replay attempts: {stats.get('replay_attempts', 0)}",
        "",
        "## Confirmed Bugs",
    ]
    if not confirmed_bugs:
        lines.append("No confirmed bugs.")
    for i, bug in enumerate(confirmed_bugs, 1):
        lines += [
            "",
            f"### BUG-{i:03d}: {bug.title} ({bug.severity.upper()})",
            "",
            f"**Endpoint:** `{bug.endpoint}`",
            f"**Severity:** {bug.severity}",
            f"**Reproducibility:** {bug.verification.reproduction_count}/{bug.verification.total_attempts}",
            f"**Impact:** {bug.impact.description}",
            f"**Recommendation:** {bug.recommendation}",
        ]
        if bug.cwe_id:
            lines.append(f"**CWE:** {bug.cwe_id}")
        if bug.poc.get("curl"):
            lines += ["", "**PoC:**", "```bash", bug.poc["curl"].strip(), "```"]
    lines += ["", "## False Positives"]
    if not false_positives:
        lines.append("No false positives recorded.")
    for fp in false_positives:
        lines += ["", f"- `{fp.finding_id}`: {fp.reason} ({fp.successful_reproductions}/{fp.attempted_reproductions})"]
    lines += ["", "## Uncertain"]
    if not uncertain:
        lines.append("No uncertain findings.")
    for u in uncertain:
        lines += ["", f"- `{u.finding_id}`: {u.reason}"]
    return "\n".join(lines) + "\n"
