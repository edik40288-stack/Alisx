from __future__ import annotations

"""Canonical ALISX CLI profile/env handling.

This module keeps launch semantics centralized so operators do not have to guess
which legacy script or verifier to run. Profiles are explicit, env is validated
before pipeline start, and safety flags are conservative by default.
"""

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from alisx.core.runtime_matrix import active_values, evidence_values, scope_values
from alisx.core.env_policy import env_target_url
from alisx.core.startup_cleanup import cleanup_runtime_artifacts, write_cleanup_report

TRUTHY = {"1", "true", "yes", "on"}
FALSY = {"0", "false", "no", "off", ""}
PROFILE_DIR = Path("config/profiles")
KNOWN_PROFILES = {
    "safe-passive",
    "safe-authenticated",
    "full-authorized-own-accounts",
    "benchmark",
    "regression",
}


@dataclass
class Profile:
    name: str
    mode: str = "full"
    input_dir: str = "data/input"
    reports_dir: str = "data/reports"
    evidence_dir: str = "data/evidence"
    decisions_path: str | None = None
    seed_data_dir: str = "seed_data"
    target_url: str | None = None
    safety: dict[str, Any] = field(default_factory=dict)
    budgets: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    reports: dict[str, Any] = field(default_factory=dict)


def _parse_scalar(value: str) -> Any:
    value = value.strip()
    if value.lower() in TRUTHY:
        return True
    if value.lower() in FALSY:
        return False
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1]
    try:
        return int(value)
    except ValueError:
        return value


def _fallback_yaml(text: str) -> dict[str, Any]:
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if value == "":
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        else:
            parent[key] = _parse_scalar(value)
    return root


def load_profile(name: str, profile_dir: Path = PROFILE_DIR) -> Profile:
    path = profile_dir / f"{name}.yaml"
    if not path.exists():
        raise ValueError(f"unknown profile '{name}'. Expected one of: {', '.join(sorted(KNOWN_PROFILES))}")
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(text) or {}
    except Exception:
        data = _fallback_yaml(text)
    data.setdefault("name", name)
    return Profile(**{k: v for k, v in data.items() if k in Profile.__dataclass_fields__})


def validate_env_for_profile(profile: Profile) -> list[str]:
    errors: list[str] = []
    scope_cfg = scope_values()
    # Env target is the single authority for live scope. The old validation only
    # looked at the static runtime matrix/profile target and rejected valid
    # .env-driven runs before RunContext could populate scope.
    if profile.name not in {"benchmark", "regression", "full-authorized-own-accounts"} and not scope_cfg.allowed_domains and not env_target_url():
        errors.append("scope missing in runtime matrix")
    active = active_values()
    evidence = evidence_values()
    if profile.name != "full-authorized-own-accounts":
        if active.authorized_active_mode:
            errors.append("authorized active runtime matrix mode is only valid with full-authorized-own-accounts")
        if active.allow_state_changing_tests:
            errors.append("state changing runtime matrix mode is only valid with full-authorized-own-accounts")
        if active.allow_race_tests and profile.name not in {"benchmark", "regression"}:
            errors.append("race runtime matrix mode requires benchmark/regression or full-authorized-own-accounts")
    if evidence.full_local_evidence and profile.name not in {"full-authorized-own-accounts", "benchmark", "regression"}:
        errors.append("full local evidence requires an explicitly authorized/local profile")
    return errors


def apply_profile_env(profile: Profile) -> None:
    # Action boundaries are intentionally not taken from profile/env files.
    # They are controlled only by the runtime matrix.
    return None


def run_unified_command(args: argparse.Namespace) -> Any:
    profile = load_profile(args.profile)
    cleanup_result = cleanup_runtime_artifacts(
        extra_dirs=[
            args.input or profile.input_dir,
            args.reports or profile.reports_dir,
            args.evidence or profile.evidence_dir,
        ]
    )
    write_cleanup_report(cleanup_result, reports_dir=args.reports or profile.reports_dir)
    apply_profile_env(profile)
    errors = validate_env_for_profile(profile)
    if errors:
        raise SystemExit("ALISX profile/env validation failed:\n- " + "\n- ".join(errors))
    from alisx.pipeline.unified_pipeline import run_unified_pipeline

    # Target URL is deliberately env-only; CLI/profile targets cannot redirect a real run.
    return run_unified_pipeline(
        mode=args.mode or profile.mode,
        input_dir=args.input or profile.input_dir,
        reports_dir=args.reports or profile.reports_dir,
        evidence_dir=args.evidence or profile.evidence_dir,
        decisions_path=args.decisions or profile.decisions_path,
        seed_data_dir=args.seed_data or profile.seed_data_dir,
        target_url=env_target_url() or None,
    )


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser("alisx")
    sub = ap.add_subparsers(required=True)

    unified = sub.add_parser("unified", help="Run the canonical unified pipeline with an explicit profile.")
    unified.add_argument("--profile", choices=sorted(KNOWN_PROFILES), default="safe-authenticated")
    unified.add_argument("--mode", choices=["full", "dry-run"], default=None)
    unified.add_argument("--input", default=None)
    unified.add_argument("--reports", default=None)
    unified.add_argument("--evidence", default=None)
    unified.add_argument("--decisions", default=None)
    unified.add_argument("--seed-data", "--seed-data-dir", dest="seed_data", default=None)
    unified.set_defaults(func=_cmd_unified)

    bench = sub.add_parser("benchmark", help="Benchmark commands.")
    bench_sub = bench.add_subparsers(required=True)
    bench_run = bench_sub.add_parser("run", help="Run benchmark profile in dry-run mode.")
    bench_run.set_defaults(func=_cmd_benchmark_run)

    deprecated = sub.add_parser("deprecated", help="Show deprecated legacy modules redirected to unified pipeline.")
    deprecated.set_defaults(func=_cmd_deprecated)

    report = sub.add_parser("report", help="Report commands.")
    report_sub = report.add_subparsers(required=True)
    report_build = report_sub.add_parser("build", help="Build reports from FINAL_DECISIONS.json.")
    report_build.add_argument("--decisions", default="data/reports/FINAL_DECISIONS.json")
    report_build.add_argument("--reports", default="data/reports")
    report_build.add_argument("--evidence", default="data/evidence")
    report_build.set_defaults(func=_cmd_report_build)
    return ap


def _print_result(result: Any) -> None:
    from alisx.operator_ux import build_operator_summary, render_final_summary, render_progress_stages, write_operator_summary

    summary = build_operator_summary(result)
    write_operator_summary(result.reports_dir, summary, getattr(result, "stages", []))
    print("ALISX unified pipeline finished (ALIS X unified pipeline finished)")
    print(render_progress_stages(getattr(result, "stages", [])))
    print(render_final_summary(summary))


def _cmd_unified(args: argparse.Namespace) -> None:
    _print_result(run_unified_command(args))


def _cmd_benchmark_run(_args: argparse.Namespace) -> None:
    from alisx.benchmark.arena import run_benchmark_arena

    result = run_benchmark_arena()
    print("ALISX benchmark arena finished")
    print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))


def _cmd_deprecated(_args: argparse.Namespace) -> None:
    from alisx.legacy_redirect import deprecated_module_map

    print(json.dumps(deprecated_module_map(), indent=2, ensure_ascii=False))


def _cmd_report_build(args: argparse.Namespace) -> None:
    from alisx.reporting.report_builder import ReportBuilder

    decisions_path = Path(args.decisions)
    decisions = json.loads(decisions_path.read_text(encoding="utf-8")) if decisions_path.exists() else []
    out = ReportBuilder(args.reports, args.evidence).build(decisions)
    print("ALISX report build finished")
    print(f"reports={out}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
