from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from alisx.nexus.route_inference import route_key as inferred_route_key
from alisx.core.env_policy import lab_max_power_enabled

from alisx.core.loader import load_dir
from alisx.core.models import Role
from alisx.analyzers.capabilities import sensitive_paths
from alisx.nexus.human_paced_guard import (HumanPaceConfig, HumanPaceState, human_delay, paced_goto, inspect_page_health, maybe_enter_dry_run, register_action, settle, should_skip_route, write_human_pace_report)

NOISE = ("/_next/", ".js", ".css", "/cdn/", "/assets/", "/images/", "/fonts/", "/rum", "favicon")
HIGH = ("graphql","kyc","account","wallet","transaction","balance","affiliate","profile","session","security","deposit","withdraw","customer","activity","pnl")

@dataclass
class RouteReplayEvidence:
    role: str
    route: str
    watched: list[str] = field(default_factory=list)
    matched: int = 0
    statuses: list[int] = field(default_factory=list)
    sensitive_hits: list[str] = field(default_factory=list)
    verdict: str = "UNKNOWN"
    error: str = ""


def _truthy(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1","true","yes","on"}


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except Exception:
        return default


async def _bounded(awaitable, timeout_sec: int, fallback=None):
    try:
        return await asyncio.wait_for(awaitable, timeout=max(1, timeout_sec))
    except asyncio.TimeoutError:
        return fallback


def _score_url(url: str) -> int:
    low = url.lower()
    score = 0
    for x in HIGH:
        if x in low: score += 20
    if any(n in low for n in NOISE): score -= 150
    return score


def _build_route_plan(input_dir: str | Path, limit: int = 10) -> list[tuple[str, list[str]]]:
    envs = load_dir(input_dir)
    frontend: dict[str, int] = {}
    api_by_host_path: dict[str, int] = {}
    for e in envs:
        try:
            p = urlparse(e.url)
            if p.scheme not in {"http","https"}: continue
            low = e.url.lower()
            if not any(n in low for n in NOISE) and "/api/" not in p.path.lower() and "graphql" not in p.path.lower():
                route = f"{p.scheme}://{p.netloc}{p.path}"
                frontend[route] = max(frontend.get(route, 0), _score_url(route) + 5)
            if any(h in low for h in HIGH) and not any(n in low for n in NOISE):
                key = f"{p.netloc}{p.path}"
                api_by_host_path[key] = max(api_by_host_path.get(key, 0), _score_url(e.url))
        except Exception:
            pass
    watched = [k for k, _ in sorted(api_by_host_path.items(), key=lambda kv: kv[1], reverse=True)[:40]]
    routes = [r for r, _ in sorted(frontend.items(), key=lambda kv: kv[1], reverse=True)[:limit]]
    return [(r, watched) for r in routes]

async def _body(resp: Any) -> Any:
    try:
        text = await resp.text()
        try: return json.loads(text)
        except Exception: return text[:10000]
    except Exception:
        return None

async def _run_role(cdp: str, role: Role, plan: list[tuple[str, list[str]]], cfg: HumanPaceConfig | None = None, pace_state: HumanPaceState | None = None) -> list[RouteReplayEvidence]:
    out: list[RouteReplayEvidence] = []
    cfg = cfg or HumanPaceConfig.from_env()
    pace_state = pace_state or HumanPaceState(role=role.value)
    from playwright.async_api import async_playwright
    async with async_playwright() as pw:
        try:
            browser = await _bounded(pw.chromium.connect_over_cdp(cdp), _int_env("ALISX_ROUTE_MEMORY_CONNECT_TIMEOUT_SEC", 25))
        except Exception as exc:
            return [RouteReplayEvidence(role=role.value, route="", verdict="NO_CDP", error=f"cdp_unavailable: {type(exc).__name__}: {str(exc)[:180]}")]
        if browser is None:
            return [RouteReplayEvidence(role=role.value, route="", verdict="NO_CDP", error="connect_timeout")]
        ctx = browser.contexts[0] if browser.contexts else await _bounded(browser.new_context(), _int_env("ALISX_ROUTE_MEMORY_OPERATION_TIMEOUT_SEC", 10))
        if ctx is None:
            await _bounded(browser.close(), 5, fallback=None)
            return [RouteReplayEvidence(role=role.value, route="", verdict="ROUTE_REPLAY_ERROR", error="context_timeout")]
        page = next((p for p in ctx.pages if not p.is_closed()), None) or await _bounded(ctx.new_page(), _int_env("ALISX_ROUTE_MEMORY_OPERATION_TIMEOUT_SEC", 10))
        if page is None:
            await _bounded(browser.close(), 5, fallback=None)
            return [RouteReplayEvidence(role=role.value, route="", verdict="ROUTE_REPLAY_ERROR", error="page_timeout")]
        for route, watched in plan:
            skip, why = should_skip_route(route, cfg, pace_state)
            if skip:
                out.append(RouteReplayEvidence(role=role.value, route=route, watched=watched[:12], verdict="SKIPPED_HUMAN_PACE", error=why))
                continue
            ev = RouteReplayEvidence(role=role.value, route=route, watched=watched[:12])
            captured: list[Any] = []
            def on_response(resp: Any) -> None:
                try:
                    rp = urlparse(resp.url)
                    key = f"{rp.netloc}{rp.path}"
                    if any(key == w or key.endswith(w) or w.endswith(key) for w in watched):
                        captured.append(resp)
                except Exception:
                    pass
            try:
                page.on("response", on_response)
                route_timeout_ms = _int_env("ALISX_ROUTE_MEMORY_TIMEOUT_MS", 16000)
                nav = await _bounded(
                    paced_goto(page, route, cfg, state, wait_until="domcontentloaded", timeout=route_timeout_ms, reason="route_memory navigation"),
                    max(2, int(route_timeout_ms / 1000) + 3 + int(cfg.max_delay_ms / 1000)),
                    fallback=None,
                )
                if nav is None:
                    raise TimeoutError("route_navigation_timeout")
                await settle(page, cfg)
                health = await inspect_page_health(page)
                if health.should_stop and cfg.stop_on_blocked_page and not lab_max_power_enabled():
                    ev.verdict = "BLOCKED_OR_404_STOP"
                    ev.error = health.reason
                    register_action(pace_state, route, blocked=True)
                    maybe_enter_dry_run(pace_state, cfg)
                    out.append(ev)
                    continue
                # Reload is disabled in the living organism by default. It can break
                # sessions and create refresh storms; use natural navigation/clicks instead.
                if _truthy("ALISX_ROUTE_MEMORY_ALLOW_RELOAD", "false") and not _truthy("ALISX_NO_PAGE_REFRESH", "true"):
                    reload_result = await _bounded(
                        page.reload(wait_until="domcontentloaded", timeout=route_timeout_ms),
                        max(2, int(route_timeout_ms / 1000) + 3),
                        fallback=None,
                    )
                    if reload_result is not None:
                        await settle(page, cfg)
                health = await inspect_page_health(page)
                if health.should_stop and cfg.stop_on_blocked_page and not lab_max_power_enabled():
                    ev.verdict = "BLOCKED_OR_404_STOP"
                    ev.error = health.reason
                    register_action(pace_state, route, blocked=True)
                    maybe_enter_dry_run(pace_state, cfg)
                    out.append(ev)
                    continue
                for resp in captured[:20]:
                    try:
                        ev.statuses.append(resp.status)
                        b = await _body(resp)
                        sp = sensitive_paths(b)
                        if sp:
                            ev.sensitive_hits.extend(sp[:12])
                    except Exception:
                        pass
                ev.matched = len(captured)
                ev.verdict = "ROUTE_REPLAY_READY" if ev.matched else "NO_NATURAL_MATCH"
                register_action(pace_state, route)
            except Exception as exc:
                register_action(pace_state, route, error=True)
                ev.verdict = "ROUTE_REPLAY_ERROR"
                ev.error = f"{type(exc).__name__}: {str(exc)[:300]}"
            finally:
                try: page.remove_listener("response", on_response)
                except Exception: pass
            out.append(ev)
        await _bounded(browser.close(), _int_env("ALISX_ROUTE_MEMORY_CLOSE_TIMEOUT_SEC", 5), fallback=None)
    return out


def run_route_memory_replay(input_dir: str | Path = "data/input", reports_dir: str | Path = "data/reports", *, attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[RouteReplayEvidence]:
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    if not _truthy("ALISX_ROUTE_MEMORY_REPLAY", "true"):
        results = [RouteReplayEvidence(role="both", route="", verdict="DISABLED")]
    else:
        plan = _build_route_plan(input_dir, int(os.getenv("ALISX_ROUTE_MEMORY_ROUTE_LIMIT", "10")))
        async def main():
            res: list[RouteReplayEvidence] = []
            cfg = HumanPaceConfig.from_env()
            states = []
            if attacker_cdp:
                st = HumanPaceState(role="attacker"); states.append(st); res.extend(await _run_role(attacker_cdp, Role.ATTACKER, plan, cfg, st))
            if victim_cdp:
                st = HumanPaceState(role="victim"); states.append(st); res.extend(await _run_role(victim_cdp, Role.VICTIM, plan, cfg, st))
            write_human_pace_report(reports_dir, cfg, states)
            return res
        if attacker_cdp or victim_cdp:
            stage_timeout = _int_env("ALISX_ROUTE_MEMORY_STAGE_TIMEOUT_SEC", 300)
            try:
                results = asyncio.run(asyncio.wait_for(main(), timeout=max(1, stage_timeout)))
            except asyncio.TimeoutError:
                results = [RouteReplayEvidence(role="both", route="", verdict="ROUTE_REPLAY_ERROR", error=f"stage_timeout>{stage_timeout}s")]
        else:
            results = [RouteReplayEvidence(role="both", route="", verdict="NO_CDP")]
    data = [asdict(x) for x in results]
    (reports_dir / "ROUTE_MEMORY_REPLAY.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    counts: dict[str,int] = {}
    for r in results: counts[r.verdict] = counts.get(r.verdict,0)+1
    lines = ["# ALIS X — Route Memory Replay", "", "Action/route-based replay reliability layer. It validates that frontend routes naturally reproduce important API/GraphQL traffic before proof execution.", "", "## Counts"]
    for k,v in sorted(counts.items()): lines.append(f"- **{k}**: {v}")
    lines += ["", "## Top route evidence"]
    for r in results[:40]:
        lines += [f"### {r.role} — {r.verdict}", f"- route: `{r.route}`", f"- matched: **{r.matched}**", f"- statuses: `{sorted(set(r.statuses))[:10]}`", f"- sensitive_hits: `{r.sensitive_hits[:12]}`"]
        if r.error: lines.append(f"- error: `{r.error}`")
        lines.append("")
    (reports_dir / "ROUTE_MEMORY_REPLAY.md").write_text("\n".join(lines), encoding="utf-8")
    return results


# --- ALISX replay-plan contract upgrade ----------------------------------
def _as_envelope_dict(item):
    """Return a RequestEnvelope-shaped dict without losing legacy inputs."""
    if hasattr(item, "to_dict"):
        item = item.to_dict()
    data = dict(item or {})
    if all(k in data for k in ("method", "url", "role", "auth_context_id")):
        env = dict(data)
    else:
        try:
            from alisx.nexus.request_envelope import from_capture
            env = from_capture(data).to_dict()
        except Exception:
            env = data
    env.setdefault("method", str(env.get("method") or "GET").upper())
    env.setdefault("url", env.get("endpoint") or "")
    env.setdefault("target_host", urlparse(str(env.get("url") or "")).hostname or "")
    env.setdefault("role", env.get("actor") or "unknown")
    env.setdefault("headers", {})
    env.setdefault("object_ids", [])
    env.setdefault("expected_behavior", {"check": "baseline_access", "expected_status": [200, 201, 204, 304], "deny_expected": False})
    return env


def _envelope_missing_fields(env: dict[str, Any]) -> list[str]:
    required = ["method", "url", "target_host", "role", "auth_context_id", "headers", "source_capture_id", "expected_behavior"]
    missing = [k for k in required if env.get(k) in (None, "", [], {})]
    if str(env.get("method") or "GET").upper() in {"POST", "PUT", "PATCH", "DELETE"} and env.get("body") in (None, "", {}, []):
        missing.append("body")
    return missing


def _route_pair_key(env: dict[str, Any]) -> str:
    return inferred_route_key(str(env.get("url") or ""), str(env.get("method") or "GET"))


def build_route_replay_plan(envelopes: list[dict[str, Any]], output_path: str | Path | None = None) -> dict[str, Any]:
    """Build exact attacker/victim route-pair replay plans.

    The output is a plan, not a claim that a bug exists. Incomplete envelopes are
    routed to repair and must not be passed to executors.
    """
    normalized = [_as_envelope_dict(e) for e in envelopes]
    by_route: dict[str, dict[str, list[dict[str, Any]]]] = {}
    repair: list[dict[str, Any]] = []
    for env in normalized:
        missing = _envelope_missing_fields(env)
        if missing:
            repair.append({"envelope": env, "missing_fields": missing, "route": _route_pair_key(env), "repair_reason": "incomplete_request_envelope"})
            continue
        route = env.get("paired_route_id") or _route_pair_key(env)
        role = str(env.get("role") or "unknown").lower()
        by_route.setdefault(route, {}).setdefault(role, []).append(env)
    plans: list[dict[str, Any]] = []
    for route, roles in by_route.items():
        attackers = roles.get("attacker") or []
        victims = roles.get("victim") or []
        for idx, (attacker, victim) in enumerate(zip(attackers, victims)):
            from alisx.nexus.replay.object_materializer import materialize_attack_recipes, materialize_foreign_object
            recipes = materialize_attack_recipes(attacker, victim)
            if not recipes:
                replay_envelope = materialize_foreign_object(attacker, victim)
                materialization = replay_envelope.get("replay_materialization") or {}
                repair.append({"envelope": replay_envelope, "missing_fields": ["materialized_foreign_object"], "route": route, "repair_reason": "foreign_object_materialization_failed", "materialization": materialization})
                continue
            for ridx, replay_envelope in enumerate(recipes):
                materialization = replay_envelope.get("replay_materialization") or {}
                strategy = materialization.get("strategy") or (replay_envelope.get("attack_recipe") or {}).get("strategy") or "materialized"
                plans.append({
                    "plan_id": f"route_replay_{hashlib.sha256(json.dumps({'route': route, 'i': idx, 'recipe': ridx, 'strategy': strategy}, sort_keys=True).encode()).hexdigest()[:16]}",
                    "paired_route_id": route,
                    "attacker_envelope": attacker,
                    "victim_envelope": victim,
                    "replay_envelope": replay_envelope,
                    "expected": replay_envelope["expected_behavior"],
                    "ready": True,
                    "repair_required": False,
                    "what_checked": "exact attacker/victim route pair replay with materialized attack recipe",
                    "data_used": [attacker.get("source_capture_id"), victim.get("source_capture_id")],
                    "materialization": materialization,
                    "attack_recipe": replay_envelope.get("attack_recipe"),
                    "why": "same endpoint exists for attacker and victim; selected recipe is inserted into concrete URL/body/graphql wire request",
                })
    # Goal-directed chain plans: intermediate micro-bugs are not final proof;
    # they become prerequisite artifacts for terminal business actions.  This
    # closes the blind chained-flow gap without bypassing normal proof/replay.
    try:
        from alisx.nexus.goal_directed_chain import build_goal_directed_chain_plans
        chain_plans = build_goal_directed_chain_plans(normalized, max_plans=int(os.getenv("ALISX_GOAL_CHAIN_MAX_PLANS", "20")))
    except Exception as exc:
        chain_plans = []
        repair.append({"repair_reason": "goal_directed_chain_planner_error", "error": str(exc)[:300]})
    for cp in chain_plans:
        replay_envelope = cp.get("replay_envelope") or {}
        plans.append({
            "plan_id": cp.get("plan_id"),
            "paired_route_id": cp.get("terminal_goal") or "goal_directed_chain",
            "attacker_envelope": replay_envelope,
            "victim_envelope": {"object_ids": [a for a in cp.get("prerequisite_artifacts", []) if a.get("role") == "victim"]},
            "replay_envelope": replay_envelope,
            "expected": cp.get("expected_behavior") or replay_envelope.get("expected_behavior"),
            "ready": True,
            "repair_required": False,
            "what_checked": "goal-directed chain replay: intermediate artifacts feed terminal business action",
            "data_used": [a.get("source_capture_id") for a in cp.get("prerequisite_artifacts", [])],
            "materialization": cp.get("materialization"),
            "attack_recipe": replay_envelope.get("attack_recipe"),
            "chain_steps": cp.get("chain_steps"),
            "why": cp.get("why"),
        })

    total = len(plans) + len(repair)
    report = {"generated_at": utcnow() if 'utcnow' in globals() else time.strftime('%Y-%m-%dT%H:%M:%SZ'), "plans": plans, "repair_queue": repair, "metrics": {"route_replay_ready": len(plans) / max(1, total)}}
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    return report
