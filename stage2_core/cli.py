from __future__ import annotations

import argparse
import sys

from .config import Stage2Config
from .loader import load_stage1_context
from .runner import run_stage2


def cmd_doctor(_: argparse.Namespace) -> int:
    try:
        cfg = Stage2Config.from_env()
        cfg.validate()
        ctx, endpoints, edges = load_stage1_context(cfg.context_path)
        print("ALISX Stage 2 doctor: ok")
        print(f"context: {cfg.context_path}")
        print(f"allowed_hosts: {', '.join(cfg.allowed_hosts)}")
        print(f"mode: {cfg.mode}")
        print(f"network: {cfg.enable_network}")
        print(f"endpoints: {len(endpoints)}")
        print(f"edges: {len(edges)}")
        print(f"output_dir: {cfg.output_dir}")
        return 0
    except Exception as exc:
        print(f"ALISX Stage 2 doctor: failed: {exc}", file=sys.stderr)
        return 2


def cmd_run(_: argparse.Namespace) -> int:
    try:
        cfg = Stage2Config.from_env()
        summary = run_stage2(cfg)
        print("ALISX Stage 2 run: completed")
        for k, v in summary.items():
            print(f"{k}: {v}")
        print(f"output_dir: {cfg.output_dir}")
        return 0
    except Exception as exc:
        print(f"ALISX Stage 2 run: failed: {exc}", file=sys.stderr)
        return 2


def cmd_plan(_: argparse.Namespace) -> int:
    try:
        cfg = Stage2Config.from_env()
        object.__setattr__(cfg, "mode", "plan_only")
        object.__setattr__(cfg, "enable_network", False)
        summary = run_stage2(cfg)
        print("ALISX Stage 2 plan: completed")
        for k, v in summary.items():
            print(f"{k}: {v}")
        print(f"output_dir: {cfg.output_dir}")
        return 0
    except Exception as exc:
        print(f"ALISX Stage 2 plan: failed: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="alisx-stage2", description="ALISX Stage 2 Core")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("doctor", help="validate .env and Stage 1 context")
    p.set_defaults(func=cmd_doctor)
    p = sub.add_parser("plan", help="generate mutation plan without network traffic")
    p.set_defaults(func=cmd_plan)
    p = sub.add_parser("run", help="run safe baseline/mutation engine")
    p.set_defaults(func=cmd_run)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
