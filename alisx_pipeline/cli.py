from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from stage1_mapper.config import MapperConfig
from stage1_mapper.cli import async_cmd_run as stage1_run_async, cmd_doctor as stage1_doctor
from stage2_core.config import Stage2Config
from stage2_core.loader import load_stage1_context
from stage2_core.runner import run_stage2
from stage3_verifier.config import Stage3Config
from stage3_verifier.loader import load_findings as stage3_load_findings
from stage3_verifier.runner import verify_all as stage3_verify_all
from .actor_capture import capture_actors
from .preflight import run_preflight
from .real_target import run_real_target
from .one_command import run_one_command


def _stage2_doctor() -> int:
    try:
        cfg2 = Stage2Config.from_env()
        print("ALISX Stage 2 config: ok")
        print(f"stage2_context_path: {cfg2.context_path}")
        print(f"stage2_output_dir: {cfg2.output_dir}")
        print(f"stage2_mode: {cfg2.mode}")
        if cfg2.context_path.exists():
            _, endpoints, edges = load_stage1_context(cfg2.context_path)
            print(f"stage2_context_loaded: endpoints={len(endpoints)} edges={len(edges)}")
        else:
            print("stage2_context_loaded: pending Stage 1 run")
        return 0
    except Exception as exc:
        print(f"ALISX Stage 2 config: failed: {exc}")
        return 2


def _stage3_doctor() -> int:
    try:
        cfg3 = Stage3Config.from_env()
        print("ALISX Stage 3 config: ok")
        print(f"stage3_stage1_output_dir: {cfg3.stage1_output_dir}")
        print(f"stage3_stage2_output_dir: {cfg3.stage2_output_dir}")
        print(f"stage3_output_dir: {cfg3.output_dir}")
        print(f"stage3_isolation_mode: {cfg3.isolation_mode}")
        print(f"stage3_proof_replay_count: {cfg3.proof_replay_count}")
        findings_path = cfg3.stage2_output_dir / "findings.jsonl"
        if findings_path.exists():
            findings = stage3_load_findings(cfg3.stage2_output_dir)
            print(f"stage3_findings_loaded: {len(findings)}")
        else:
            print("stage3_findings_loaded: pending Stage 2 run")
        return 0
    except Exception as exc:
        print(f"ALISX Stage 3 config: failed: {exc}")
        return 2


def cmd_doctor(args: argparse.Namespace) -> int:
    rc1 = stage1_doctor(args)
    rc2 = _stage2_doctor()
    rc3 = _stage3_doctor()
    return max(rc1, rc2, rc3)


async def cmd_run_async(args: argparse.Namespace) -> int:
    print("ALISX Pipeline :: Stage 1 → Stage 2 → Stage 3")
    if not args.skip_stage1:
        rc = await stage1_run_async(args)
        if rc != 0:
            return rc
    if not args.skip_stage2:
        cfg2 = Stage2Config.from_env()
        summary2 = run_stage2(cfg2)
        print("ALISX Stage 2: completed")
        for k, v in summary2.items():
            print(f"stage2_{k}: {v}")
        print(f"stage2_output_dir: {cfg2.output_dir}")
    if not args.skip_stage3:
        cfg3 = Stage3Config.from_env()
        summary3 = await stage3_verify_all(cfg3, finding_id=args.finding_id)
        print("ALISX Stage 3: completed")
        for k, v in summary3.items():
            print(f"stage3_{k}: {v}")
        print(f"stage3_output_dir: {cfg3.output_dir}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    return asyncio.run(cmd_run_async(args))


async def cmd_verify_async(args: argparse.Namespace) -> int:
    cfg3 = Stage3Config.from_env()
    if args.finding_id:
        print(f"ALISX Stage 3: verifying single finding {args.finding_id}")
    summary = await stage3_verify_all(cfg3, finding_id=args.finding_id)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    return asyncio.run(cmd_verify_async(args))



def cmd_real_hunt(args: argparse.Namespace) -> int:
    cfg2 = Stage2Config.from_env()
    summary2 = run_stage2(cfg2)
    print("ALISX Real Hunt: Stage 2 completed")
    print(json.dumps(summary2, ensure_ascii=False, indent=2))
    gate = ((summary2.get("professional_real_matrix_v9") or {}).get("quality_gate") or summary2.get("professional_v9_quality_gate") or {})
    if args.fail_on_gate and gate and not gate.get("passed"):
        print("ALISX Real Hunt: quality gate failed")
        return 3
    if not args.skip_stage3:
        cfg3 = Stage3Config.from_env()
        summary3 = asyncio.run(stage3_verify_all(cfg3, finding_id=args.finding_id))
        print("ALISX Real Hunt: Stage 3 completed")
        print(json.dumps(summary3, ensure_ascii=False, indent=2))
    return 0


def cmd_preflight_real(args: argparse.Namespace) -> int:
    return run_preflight(soft=args.soft)


def cmd_real_target(args: argparse.Namespace) -> int:
    return run_real_target(skip_capture=args.skip_capture, skip_stage3=args.skip_stage3, fail_on_gate=args.fail_on_gate, require_verified=args.require_verified)


def cmd_one_command(args: argparse.Namespace) -> int:
    return run_one_command(
        selftest=args.selftest,
        skip_capture=args.skip_capture,
        skip_stage3=args.skip_stage3,
        require_verified=args.require_verified,
    )

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="alisx-pipeline", description="ALISX unified Stage 1 + Stage 2 + Stage 3 orchestrator")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("doctor", help="validate .env and all stage settings")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("run", help="run Stage 1, Stage 2, then Stage 3 using .env")
    p.add_argument("--skip-stage1", action="store_true", help="use existing Stage 1 output")
    p.add_argument("--skip-stage2", action="store_true", help="use existing Stage 2 output")
    p.add_argument("--skip-stage3", action="store_true", help="stop after Stage 2")
    p.add_argument("--no-session-export", action="store_true", help="Stage 1: do not export session files")
    p.add_argument("--finding-id", help="Stage 3: verify only one finding after Stage 2")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("capture-actors", help="capture actor sessions A/B/LOW from attached Chrome CDP ports")
    p.set_defaults(func=lambda args: capture_actors())


    p = sub.add_parser("real-hunt", help="run workflow-first professional hunt from captured A/B Chrome traffic; no Stage1 crawler")
    p.add_argument("--skip-stage3", action="store_true")
    p.add_argument("--finding-id")
    p.add_argument("--fail-on-gate", action="store_true", default=True)
    p.set_defaults(func=cmd_real_hunt)


    p = sub.add_parser("preflight-real", help="validate real-target env and attached Chrome actor ports")
    p.add_argument("--soft", action="store_true", help="print failures but return success")
    p.set_defaults(func=cmd_preflight_real)

    p = sub.add_parser("real-target", help="single real target workflow: preflight -> capture actors -> run professional matrix -> verify/report")
    p.add_argument("--skip-capture", action="store_true", help="use existing out/stage1/captured_requests_*.jsonl and sessions")
    p.add_argument("--skip-stage3", action="store_true", help="stop after professional matrix")
    p.add_argument("--no-fail-on-gate", dest="fail_on_gate", action="store_false", default=True, help="do not fail exit code when material quality gate fails")
    p.add_argument("--require-verified", action="store_true", help="non-zero exit if no verified findings are produced")
    p.set_defaults(func=cmd_real_target)


    p = sub.add_parser("one-command", help="one command full organism: preflight -> capture A/B -> professional matrix -> verifier/report")
    p.add_argument("--selftest", action="store_true", help="run integrated local benchmark instead of a real target")
    p.add_argument("--skip-capture", action="store_true", help="use existing captured_requests/session files")
    p.add_argument("--skip-stage3", action="store_true", help="stop after professional matrix")
    p.add_argument("--require-verified", action="store_true", help="non-zero exit if no verified findings are produced")
    p.set_defaults(func=cmd_one_command)


    p = sub.add_parser("organism", help="ONE COMMAND organism: preflight .env/CDP -> wait while you browse A/B -> capture -> matrix -> verifier/report")
    p.add_argument("--selftest", action="store_true", help="run integrated local benchmark instead of a real target")
    p.add_argument("--skip-capture", action="store_true", help="use existing captured_requests/session files")
    p.add_argument("--skip-stage3", action="store_true", help="stop after professional matrix")
    p.add_argument("--require-verified", action="store_true", help="non-zero exit if no verified findings are produced")
    p.set_defaults(func=cmd_one_command)

    p = sub.add_parser("verify", help="run only Stage 3 verification against existing Stage 1/2 outputs")
    p.add_argument("--finding-id", help="verify only one Stage 2 finding")
    p.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
