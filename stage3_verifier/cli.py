from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import json

from .config import Stage3Config
from .runner import verify_all
from .loader import load_findings, load_results, load_stage1_context, load_session_secrets, build_chain
from .poc_generator import PoCGenerator


def cmd_doctor(args) -> int:
    try:
        cfg = Stage3Config.from_env(args.env)
        print("Stage 3 doctor: OK")
        print(f"stage1_output_dir={cfg.stage1_output_dir}")
        print(f"stage2_output_dir={cfg.stage2_output_dir}")
        print(f"stage3_output_dir={cfg.output_dir}")
        print(f"allowed_hosts={','.join(cfg.allowed_hosts)}")
        print(f"isolation_mode={cfg.isolation_mode}")
        print(f"proof_replay_count={cfg.proof_replay_count}")
        return 0
    except Exception as exc:
        print(f"Stage 3 doctor: FAIL: {exc}")
        return 2


def cmd_verify(args) -> int:
    cfg = Stage3Config.from_env(args.env)
    if args.stage1_out:
        cfg.stage1_output_dir = Path(args.stage1_out)
    if args.stage2_out:
        cfg.stage2_output_dir = Path(args.stage2_out)
    if args.output:
        cfg.output_dir = Path(args.output)
    result = asyncio.run(verify_all(cfg, finding_id=args.finding_id))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_report(args) -> int:
    cfg = Stage3Config.from_env(args.env)
    report = Path(args.input or cfg.output_dir / "report_verified.md")
    if not report.exists():
        print(f"Report not found: {report}")
        return 2
    print(report.read_text(encoding="utf-8"))
    return 0


def cmd_export_poc(args) -> int:
    cfg = Stage3Config.from_env(args.env)
    findings = load_findings(cfg.stage2_output_dir, finding_id=getattr(args, "finding_id", None))
    results = load_results(cfg.stage2_output_dir)
    ctx = load_stage1_context(cfg.stage1_output_dir)
    session = load_session_secrets(cfg.stage1_output_dir)
    edges = ctx.get("edges") or []
    gen = PoCGenerator(cfg.poc_include_secrets, cfg.max_poc_size_kb)
    fmt = str(args.format or "curl").lower()
    if fmt not in {"curl", "python", "bash", "har", "all"}:
        print(f"Unsupported PoC format: {fmt}")
        return 2
    default_name = "poc_export" + {"curl":".sh", "bash":".sh", "python":".py", "har":".har", "all":".txt"}[fmt]
    out = Path(args.output or cfg.output_dir / default_name)
    out.parent.mkdir(parents=True, exist_ok=True)
    chunks = []
    for idx, finding in enumerate(findings, 1):
        chain = build_chain(finding, results, edges)
        if not chain:
            continue
        title = f"# Finding {finding.get('id') or finding.get('finding_id') or idx}"
        if fmt == "curl":
            content = gen.generate_curl(chain, session)
        elif fmt == "python":
            content = gen.generate_python(chain)
        elif fmt == "bash":
            content = gen.generate_bash(chain, session)
        elif fmt == "har":
            content = gen.generate_har(chain)
        else:
            bundle = gen.generate_all(chain, session)
            content = "\n\n".join(f"## {k}\n{v}" for k, v in bundle.items())
        chunks.append(title + "\n" + content)
    from .artifact import atomic_write_text
    atomic_write_text(out, "\n\n".join(chunks))
    print(f"PoC exported: {out}")
    return 0

def cmd_stats(args) -> int:
    cfg = Stage3Config.from_env(args.env)
    summary = cfg.output_dir / "summary.json"
    if not summary.exists():
        print("No summary.json yet. Run alisx-stage3 verify first.")
        return 2
    print(summary.read_text(encoding="utf-8"))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="alisx-stage3", description="ALISX Stage 3 proof verifier")
    p.add_argument("--env", default=".env", help="Path to .env file")
    sub = p.add_subparsers(dest="command", required=True)
    d = sub.add_parser("doctor")
    d.set_defaults(func=cmd_doctor)
    v = sub.add_parser("verify")
    v.add_argument("--stage1-out")
    v.add_argument("--stage2-out")
    v.add_argument("--output")
    v.add_argument("--finding-id")
    v.set_defaults(func=cmd_verify)
    r = sub.add_parser("report")
    r.add_argument("--input")
    r.set_defaults(func=cmd_report)
    e = sub.add_parser("export-poc")
    e.add_argument("--format", default="curl", choices=["curl", "python", "bash", "har", "all"])
    e.add_argument("--output")
    e.add_argument("--finding-id")
    e.set_defaults(func=cmd_export_poc)
    s = sub.add_parser("stats")
    s.set_defaults(func=cmd_stats)
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
