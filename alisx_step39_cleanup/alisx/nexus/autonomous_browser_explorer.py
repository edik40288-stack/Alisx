from __future__ import annotations

import asyncio
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse
from alisx.nexus.human_paced_guard import HumanPaceConfig, HumanPaceState, human_delay, inspect_page_health, maybe_enter_dry_run, register_action, settle, should_skip_route, write_human_pace_report
from alisx.core.env_policy import env_target_url, lab_max_power_enabled

SAFE_TEXT = ("settings","profile","security","sessions","wallet","overview","activity","transactions","affiliate","referral","kyc","account","api","developer","billing","notifications","privacy","dashboard")
UNSAFE_TEXT = ("withdraw","transfer","delete","remove","submit","confirm","pay","buy","sell","trade","order","disable","revoke","logout","sign out","close")

@dataclass
class ExplorerAction:
    role: str
    action: str
    target: str
    verdict: str
    reason: str
    from_url: str = ""
    to_url: str = ""
    details: dict[str, Any] = field(default_factory=dict)


def _truthy(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1","true","yes","on"}


def _target_base() -> str:
    t = env_target_url()
    return (t if t.startswith("http") else "https://" + t) if t else ""


def _planned_routes(limit: int) -> list[str]:
    base = _target_base().rstrip("/")
    if not base: return []
    paths = ["/dashboard","/settings","/settings?tab=profile","/settings?tab=security","/wallet-overview","/transactions","/account","/affiliate","/user-affiliate","/p-and-l","/deposit-crypto","/withdraw-crypto","/developer","/api","/billing","/notifications","/privacy"]
    return [urljoin(base + "/", p.lstrip("/")) for p in paths][:limit]

async def _inspect(page: Any) -> dict[str, Any]:
    try:
        return await page.evaluate("""() => {
          const vis = (e) => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length);
          const links = Array.from(document.querySelectorAll('a[href]')).filter(vis).slice(0,120).map((a,i)=>({i, text:(a.innerText||a.textContent||'').trim().slice(0,80), href:a.href}));
          const buttons = Array.from(document.querySelectorAll('button,[role=button]')).filter(vis).slice(0,80).map((b,i)=>({i, text:(b.innerText||b.textContent||'').trim().slice(0,80), disabled:!!b.disabled}));
          const forms = Array.from(document.querySelectorAll('form')).slice(0,20).map((f,i)=>({i, action:f.action, method:f.method, inputs:Array.from(f.querySelectorAll('input,select,textarea')).map(x=>({name:x.name,type:x.type,placeholder:x.placeholder})).slice(0,20)}));
          return {url: location.href, title: document.title, links, buttons, forms};
        }""")
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}


def _safe_link(href: str, text: str) -> bool:
    if lab_max_power_enabled():
        return True
    low = (href + " " + text).lower()
    if any(x in low for x in UNSAFE_TEXT): return False
    return any(x in low for x in SAFE_TEXT)

async def _run_role(cdp: str, role: str, max_actions: int, cfg: HumanPaceConfig | None = None, pace_state: HumanPaceState | None = None) -> list[ExplorerAction]:
    out: list[ExplorerAction] = []
    cfg = cfg or HumanPaceConfig.from_env()
    pace_state = pace_state or HumanPaceState(role=role)
    max_actions = min(max_actions, cfg.max_actions_per_role) if cfg.enabled else max_actions
    from playwright.async_api import async_playwright
    async with async_playwright() as pw:
        browser = await pw.chromium.connect_over_cdp(cdp)
        ctx = browser.contexts[0] if browser.contexts else await browser.new_context()
        page = next((p for p in ctx.pages if not p.is_closed()), None) or await ctx.new_page()
        seen: set[str] = set()
        queue = _planned_routes(max(5, max_actions // 2))
        while queue and len(out) < max_actions:
            url = queue.pop(0)
            if url in seen: continue
            skip, why = should_skip_route(url, cfg, pace_state)
            if skip:
                out.append(ExplorerAction(role, "skip_human_pace", url, "SKIPPED", why, getattr(page, "url", "") or "", getattr(page, "url", "") or ""))
                continue
            seen.add(url)
            before = getattr(page, "url", "") or ""
            try:
                await human_delay(cfg, "before autonomous navigation")
                await page.goto(url, wait_until="domcontentloaded", timeout=int(os.getenv("ALISX_BROWSER_AUTONOMY_TIMEOUT_MS", "14000")))
                await settle(page, cfg)
                health = await inspect_page_health(page)
                if health.should_stop and cfg.stop_on_blocked_page and not lab_max_power_enabled():
                    register_action(pace_state, url, blocked=True)
                    maybe_enter_dry_run(pace_state, cfg)
                    out.append(ExplorerAction(role, "navigate", url, "BLOCKED_OR_404_STOP", health.reason, before, getattr(page, "url", "") or ""))
                    continue
                register_action(pace_state, url)
                snap = await _inspect(page)
                out.append(ExplorerAction(role, "navigate", url, "DONE", "safe route opened", before, getattr(page, "url", "") or "", {"links": len(snap.get("links", [])), "buttons": len(snap.get("buttons", [])), "forms": len(snap.get("forms", []))}))
                for a in snap.get("links", [])[:40]:
                    href = a.get("href") or ""
                    text = a.get("text") or ""
                    if href and href not in seen and _safe_link(href, text) and len(queue) < max_actions:
                        queue.append(href)
                # Record safe button candidates, but do not click buttons that may submit/mutate.
                for b in snap.get("buttons", [])[:12]:
                    text = b.get("text") or ""
                    if text and (lab_max_power_enabled() or (not any(x in text.lower() for x in UNSAFE_TEXT) and any(x in text.lower() for x in SAFE_TEXT))):
                        out.append(ExplorerAction(role, "button_candidate", text, "PLANNED", "safe-looking button recorded; no destructive click", page.url, page.url, b))
                        if len(out) >= max_actions: break
            except Exception as exc:
                register_action(pace_state, url, error=True)
                out.append(ExplorerAction(role, "navigate", url, "ERROR", f"{type(exc).__name__}: {str(exc)[:250]}", before, getattr(page, "url", "") or ""))
        await browser.close()
    return out


def run_autonomous_browser_explorer(reports_dir: str | Path = "data/reports", *, attacker_cdp: str | None = None, victim_cdp: str | None = None) -> list[ExplorerAction]:
    reports_dir = Path(reports_dir); reports_dir.mkdir(parents=True, exist_ok=True)
    max_actions = int(os.getenv("ALISX_BROWSER_AUTONOMY_MAX_ACTIONS", "60"))
    if not _truthy("ALISX_BROWSER_AUTONOMY", "true"):
        results = [ExplorerAction("both", "disabled", "", "SKIPPED", "disabled")]
    else:
        async def main():
            res: list[ExplorerAction] = []
            per = max(1, max_actions // max(1, int(bool(attacker_cdp)) + int(bool(victim_cdp))))
            cfg = HumanPaceConfig.from_env()
            states = []
            if attacker_cdp:
                st = HumanPaceState(role="attacker"); states.append(st); res.extend(await _run_role(attacker_cdp, "attacker", per, cfg, st))
            if victim_cdp:
                st = HumanPaceState(role="victim"); states.append(st); res.extend(await _run_role(victim_cdp, "victim", per, cfg, st))
            write_human_pace_report(reports_dir, cfg, states)
            return res
        results = asyncio.run(main()) if (attacker_cdp or victim_cdp) else [ExplorerAction("both", "no_cdp", "", "SKIPPED", "no CDP")]
    (reports_dir / "AUTONOMOUS_BROWSER_EXPLORER.json").write_text(json.dumps([asdict(x) for x in results], indent=2, ensure_ascii=False), encoding="utf-8")
    counts: dict[str,int] = {}
    for r in results: counts[r.verdict] = counts.get(r.verdict,0)+1
    lines = ["# ALIS X — Autonomous Browser Explorer", "", "Safe browser autonomy layer: expands coverage through target routes and safe navigation, records risky UI candidates without submit/destructive clicks.", "", "## Counts"]
    for k,v in sorted(counts.items()): lines.append(f"- **{k}**: {v}")
    lines += ["", "## Actions"]
    for r in results[:80]:
        lines += [f"- **{r.verdict}** `{r.role}` {r.action}: `{r.target}` → `{r.to_url}` — {r.reason}"]
    (reports_dir / "AUTONOMOUS_BROWSER_EXPLORER.md").write_text("\n".join(lines), encoding="utf-8")
    return results
