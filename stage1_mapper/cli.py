from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path

from .cdp_handshake import ManualToAutoHandshake
from .config import MapperConfig
from .crawler import DirectedCrawler
from .models import SessionState
from .storage import make_store

BANNER = "ALIS X Stage-1 Mapper :: .env controlled :: authorized targets only"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="alisx-stage1", description="Stage-1 contextual mapper for authorized web targets")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="Validate .env and scope boundaries")
    run = sub.add_parser("run", help="Run Stage 1: CDP handshake, crawl, normalize/export")
    run.add_argument("--no-session-export", action="store_true", help="Do not write session_state files to output")
    sub.add_parser("attach-only", help="Only perform Phase 1 and export captured session")
    sub.add_parser("crawl-only", help="Run from ALISX_STAGE1_SESSION_FILE")
    return parser


def load_cfg() -> MapperConfig:
    return MapperConfig.from_env()


def cmd_doctor(_: argparse.Namespace) -> int:
    try:
        cfg = load_cfg()
        print("ALISX Stage 1 doctor: ok")
        print(f"target_url: {cfg.target_url}")
        print(f"allowed_hosts: {', '.join(cfg.allowed_hosts)}")
        print(f"output_dir: {cfg.output_dir}")
        print(f"scope_discovery: {cfg.scope_discovery}")
        print(f"interaction_mode: {cfg.interaction_mode}")
        print(f"browser_mode: {cfg.crawl_browser_mode}")
        return 0
    except Exception as exc:
        print(f"ALISX Stage 1 doctor: failed: {exc}")
        return 2


async def capture_session(cfg: MapperConfig) -> SessionState:
    handshake = ManualToAutoHandshake(cfg)
    state = await handshake.run()
    store = make_store(cfg.redis_url)
    store.put("latest", state)
    return state


def write_session_files(cfg: MapperConfig, state: SessionState, no_export: bool = False) -> None:
    if no_export:
        return
    out = Path(cfg.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    redacted_path = out / "session_state.redacted.json"
    redacted_path.write_text(state.to_json(redact=True), encoding="utf-8")
    print(f"[OK] Redacted session written: {redacted_path}")
    if cfg.export_session_secrets:
        secret_path = out / "session_state.secrets.json"
        secret_path.write_text(state.to_json(redact=False), encoding="utf-8")
        try:
            os.chmod(secret_path, 0o600)
        except Exception:
            pass
        print(f"[OK] Sensitive session written: {secret_path}")


async def run_crawler(cfg: MapperConfig, state: SessionState) -> None:
    crawler = DirectedCrawler(cfg, state)
    graph = await crawler.run()
    out = Path(cfg.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    graph_json = out / "target_context_schema.json"
    graph_csv = out / "nodes.csv"
    edges_csv = out / "edges.csv"
    scope_json = out / "scope_candidates.json"
    graph.export_json(graph_json)
    graph.export_nodes_csv(graph_csv)
    graph.export_edges_csv(edges_csv)
    if cfg.record_out_of_scope_candidates:
        crawler.scope.export_json(scope_json)
    schema = graph.schema()
    print(f"[OK] Target Context Schema: {graph_json}")
    print(f"[OK] Nodes CSV: {graph_csv}")
    print(f"[OK] Edges CSV: {edges_csv}")
    if cfg.record_out_of_scope_candidates:
        print(f"[OK] Scope candidates: {scope_json}")
    print(f"[STATS] nodes={schema.stats['nodes']} edges={schema.stats['edges']} auth_markers={schema.stats['auth_markers']}")


async def async_cmd_run(args: argparse.Namespace) -> int:
    print(BANNER)
    cfg = load_cfg()
    session_path = Path(cfg.session_file) if cfg.session_file else None

    if session_path and session_path.exists():
        print(f"[SESSION] Reusing existing session file: {session_path}")
        state = SessionState.from_json(session_path.read_text(encoding="utf-8"))
    else:
        if session_path:
            print(f"[SESSION] Session file not found yet: {session_path}")
            print("[SESSION] Capturing fresh session from attached Chrome, then writing this file.")
        state = await capture_session(cfg)

    write_session_files(cfg, state, no_export=getattr(args, "no_session_export", False))
    await run_crawler(cfg, state)
    return 0


async def async_cmd_attach_only(_: argparse.Namespace) -> int:
    print(BANNER)
    cfg = load_cfg()
    state = await capture_session(cfg)
    write_session_files(cfg, state, no_export=False)
    return 0


async def async_cmd_crawl_only(_: argparse.Namespace) -> int:
    print(BANNER)
    cfg = load_cfg()
    if not cfg.session_file:
        raise SystemExit("Set ALISX_STAGE1_SESSION_FILE for crawl-only")
    state = SessionState.from_json(Path(cfg.session_file).read_text(encoding="utf-8"))
    await run_crawler(cfg, state)
    return 0


async def async_main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "doctor":
        return cmd_doctor(args)
    if args.cmd == "run":
        return await async_cmd_run(args)
    if args.cmd == "attach-only":
        return await async_cmd_attach_only(args)
    if args.cmd == "crawl-only":
        return await async_cmd_crawl_only(args)
    return 2


def main() -> None:
    raise SystemExit(asyncio.run(async_main()))


if __name__ == "__main__":
    main()
