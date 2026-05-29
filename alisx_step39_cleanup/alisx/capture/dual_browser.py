from __future__ import annotations

import asyncio
import hashlib
import json
import re
import signal
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from playwright.async_api import Error as PlaywrightError
except Exception:  # pragma: no cover
    PlaywrightError = Exception
from urllib.parse import urlparse

from alisx.core.config import SafetyConfig
from alisx.core.env_policy import lab_max_power_enabled

_SECRET_HEADERS = {"authorization", "cookie", "x-csrf-token", "x-xsrf-token", "csrf-token", "set-cookie"}
_JSON_CT = ("application/json", "application/graphql-response+json")
_TEXT_CT = ("text/", "application/graphql", "application/x-www-form-urlencoded")
_MAX_BODY_CHARS = 250_000

def _max_body_chars() -> int:
    return 50_000_000 if lab_max_power_enabled() else _MAX_BODY_CHARS

@dataclass
class CaptureStats:
    attacker: int = 0
    victim: int = 0
    skipped_out_of_scope: int = 0
    response_body_failures: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "attacker": self.attacker,
            "victim": self.victim,
            "skipped_out_of_scope": self.skipped_out_of_scope,
            "response_body_failures": self.response_body_failures,
        }


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%S-%fZ")


def _safe_name(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9_.-]+", "_", value)
    return value[:90].strip("_") or "request"


def _in_scope(url: str, domains: list[str]) -> bool:
    if not domains:
        return True
    host = urlparse(url).hostname or ""
    host = host.lower()
    return any(host == d.lower() or host.endswith("." + d.lower()) for d in domains)


def _kind(url: str, method: str, post_data: str | None) -> str:
    u = url.lower()
    body = (post_data or "").lower()
    if "/graphql" in u or "query" in body or "mutation" in body:
        return "graphql"
    if any(x in u for x in ("validate", "session")):
        return "validate"
    if any(x in u for x in ("kyc", "wallet", "account", "transaction", "affiliate", "withdraw", "deposit", "profile", "user")):
        return "business"
    return method.lower()


def _header_dict(headers: dict[str, str], keep_secrets: bool) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        lk = k.lower()
        if not keep_secrets and lk in _SECRET_HEADERS:
            digest = hashlib.sha256(str(v).encode()).hexdigest()[:16] if v else "empty"
            out[k] = f"***redacted:{digest}***"
        else:
            out[k] = v
    return out


def _parse_possible_json(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    s = value.strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except Exception:
        return value[:_max_body_chars()]


async def _response_body(response: Any) -> Any:
    try:
        headers = await response.all_headers()
    except Exception:
        headers = getattr(response, "headers", {}) or {}
    content_type = (headers.get("content-type") or headers.get("Content-Type") or "").lower()
    if not any(x in content_type for x in (*_JSON_CT, *_TEXT_CT)):
        return None
    try:
        text = await response.text()
    except asyncio.CancelledError:
        return None
    except Exception:
        return None
    if len(text) > _max_body_chars():
        text = text[:_max_body_chars()] + "...<truncated>"
    return _parse_possible_json(text)


class DualBrowserCapture:
    """Headful two-profile browser capture using Playwright.

    It is intentionally a capture layer, not an exploit layer. It watches requests
    made by two logged-in browser profiles, tags them as attacker/victim, writes
    ALIS traffic envelopes into data/input, and can run NEXUS analysis after exit.
    """

    def __init__(
        self,
        cfg: SafetyConfig,
        input_dir: str | Path = "data/input",
        profile_dir: str | Path = "data/browser_profiles",
        keep_secrets: bool = False,
    ) -> None:
        self.cfg = cfg
        self.input_dir = Path(input_dir)
        self.profile_dir = Path(profile_dir)
        self.keep_secrets = keep_secrets
        self.stats = CaptureStats()
        self._seq = 0
        self._tasks: set[asyncio.Task[Any]] = set()
        self._closed = False
        self.input_dir.mkdir(parents=True, exist_ok=True)
        self.profile_dir.mkdir(parents=True, exist_ok=True)

    async def run(self, url: str, headless: bool = False) -> CaptureStats:
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:  # pragma: no cover - depends on optional package
            raise RuntimeError(
                "Playwright is not installed. Run: pip install playwright && python -m playwright install chromium"
            ) from exc

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:  # Windows event loop compatibility
                pass

        async with async_playwright() as p:
            attacker_ctx = await p.chromium.launch_persistent_context(
                str(self.profile_dir / "attacker"), headless=headless, viewport={"width": 1380, "height": 900}
            )
            victim_ctx = await p.chromium.launch_persistent_context(
                str(self.profile_dir / "victim"), headless=headless, viewport={"width": 1380, "height": 900}
            )
            await self._wire_context(attacker_ctx, "attacker")
            await self._wire_context(victim_ctx, "victim")
            attacker_page = attacker_ctx.pages[0] if attacker_ctx.pages else await attacker_ctx.new_page()
            victim_page = victim_ctx.pages[0] if victim_ctx.pages else await victim_ctx.new_page()
            await attacker_page.goto(url)
            await victim_page.goto(url)
            print("ALIS NEXUS dual capture is running.")
            print("Log into ATTACKER in the first browser and VICTIM in the second browser, then click target flows.")
            print("Press Ctrl+C in this terminal to stop capture and write stats.")
            try:
                await stop.wait()
            finally:
                await self._drain_tasks()
                await attacker_ctx.close()
                await victim_ctx.close()
                self._write_capture_summary()
        return self.stats

    def _track_task(self, coro: Any) -> None:
        if self._closed:
            try:
                if hasattr(coro, "close"):
                    coro.close()
            except Exception:
                pass
            return
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        def _done(t: asyncio.Task[Any]) -> None:
            self._tasks.discard(t)
            try:
                t.result()
            except asyncio.CancelledError:
                return
            except Exception as exc:
                msg = str(exc)
                if "Target page, context or browser has been closed" in msg or "closed" in msg.lower():
                    # Expected when user stops capture or closes attached browser.
                    return
                print(f"[ALIS][capture:warn] background capture task failed: {type(exc).__name__}: {exc}", flush=True)
        task.add_done_callback(_done)

    async def _drain_tasks(self, timeout: float = 3.0) -> None:
        self._closed = True
        tasks = list(self._tasks)
        if not tasks:
            return
        try:
            await asyncio.wait(tasks, timeout=timeout)
        except Exception:
            pass
        for t in tasks:
            if not t.done():
                t.cancel()

    async def _wire_context(self, context: Any, role: str) -> None:
        context.on("response", lambda response: self._track_task(self._capture_response(role, response)))

    async def _capture_response(self, role: str, response: Any) -> None:
        if self._closed:
            return
        try:
            request = response.request
        except Exception:
            return
        try:
            url = request.url
        except Exception:
            return
        if not lab_max_power_enabled() and not _in_scope(url, self.cfg.target_domains):
            self.stats.skipped_out_of_scope += 1
            return
        try:
            method = request.method.upper()
        except Exception:
            return
        # Focus on APIs; skip static assets to keep input useful.
        resource_type = getattr(request, "resource_type", "")
        if resource_type in {"image", "font", "stylesheet", "media"}:
            return
        try:
            post_data = request.post_data
        except Exception:
            post_data = None
        try:
            status = response.status
        except Exception:
            status = None
        body = await _response_body(response)
        if body is None:
            try:
                headers = await response.all_headers()
                ct = headers.get("content-type", "")
                if any(x in ct.lower() for x in (*_JSON_CT, *_TEXT_CT)):
                    self.stats.response_body_failures += 1
            except Exception:
                pass
        try:
            req_headers = await request.all_headers()
        except Exception:
            req_headers = getattr(request, "headers", {}) or {}
        try:
            res_headers = await response.all_headers()
        except Exception:
            res_headers = getattr(response, "headers", {}) or {}
        envelope = {
            "alis_schema": "traffic_envelope_v1",
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "capture_role": role,
            "request": {
                "url": url,
                "method": method,
                "headers": _header_dict(req_headers, self.keep_secrets),
                "body": _parse_possible_json(post_data),
            },
            "response": {
                "url": url,
                "status": status,
                "headers": _header_dict(res_headers, False),
                "body": body,
            },
            "capture_context": {
                "resource_type": resource_type,
                "kind": _kind(url, method, post_data),
                "secrets_kept": self.keep_secrets,
            },
        }
        self._seq += 1
        kind = envelope["capture_context"]["kind"]
        fname = f"{_utc_stamp()}_{self._seq:05d}_{role}_{kind}_{_safe_name(urlparse(url).path)}.json"
        (self.input_dir / fname).write_text(json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8")
        if role == "attacker":
            self.stats.attacker += 1
        elif role == "victim":
            self.stats.victim += 1

    def _write_capture_summary(self) -> None:
        summary = {
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "target_domains": self.cfg.target_domains,
            "keep_secrets": self.keep_secrets,
            "stats": self.stats.as_dict(),
        }
        (self.input_dir / "_capture_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def run_dual_capture(
    url: str,
    input_dir: str | Path = "data/input",
    profile_dir: str | Path = "data/browser_profiles",
    headless: bool = False,
    keep_secrets: bool = False,
) -> CaptureStats:
    cfg = SafetyConfig.from_env()
    cap = DualBrowserCapture(cfg, input_dir=input_dir, profile_dir=profile_dir, keep_secrets=keep_secrets)
    try:
        return asyncio.run(cap.run(url=url, headless=headless))
    except KeyboardInterrupt:
        print("\n[ALIS] Capture interrupted. Finalizing saved traffic...")
        cap._write_capture_summary()
        return cap.stats


class AttachedCDPCapture(DualBrowserCapture):
    """Capture layer that attaches to already-open Chrome sessions over CDP.

    Use this when Google/OAuth rejects Playwright-launched browsers. The user
    starts two normal Chrome instances with --remote-debugging-port and separate
    --user-data-dir values, logs in manually, then ALIS attaches and listens.
    """

    async def run_attached(
        self,
        attacker_cdp: str,
        victim_cdp: str,
        url: str | None = None,
    ) -> CaptureStats:
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:  # pragma: no cover - depends on optional package
            raise RuntimeError(
                "Playwright is not installed. Run: pip install playwright && python -m playwright install chromium"
            ) from exc

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:  # Windows event loop compatibility
                pass

        async with async_playwright() as p:
            attacker_browser = await p.chromium.connect_over_cdp(attacker_cdp)
            victim_browser = await p.chromium.connect_over_cdp(victim_cdp)

            await self._wire_browser(attacker_browser, "attacker", url)
            await self._wire_browser(victim_browser, "victim", url)

            print("ALIS NEXUS attached capture is running.")
            print(f"ATTACKER CDP: {attacker_cdp}")
            print(f"VICTIM CDP:   {victim_cdp}")
            print("Keep both Chrome windows open and click target flows manually.")
            print("Press Ctrl+C in this terminal to stop capture and run optional analysis.")
            try:
                await stop.wait()
            finally:
                await self._drain_tasks()
                self._write_capture_summary()
                # Do not close remote Chrome windows. Leaving the async_playwright
                # context is enough to drop the CDP connection.
        return self.stats

    async def _wire_browser(self, browser: Any, role: str, url: str | None = None) -> None:
        contexts = list(getattr(browser, "contexts", []) or [])
        if not contexts:
            contexts = [await browser.new_context()]
        for context in contexts:
            await self._wire_context(context, role)
            # Tag future tabs too.
            context.on("page", lambda page, r=role: None)
            pages = list(getattr(context, "pages", []) or [])
            if url and not pages:
                page = await context.new_page()
                await page.goto(url)


def run_attached_capture(
    attacker_cdp: str,
    victim_cdp: str,
    url: str | None = None,
    input_dir: str | Path = "data/input",
    keep_secrets: bool = False,
) -> CaptureStats:
    cfg = SafetyConfig.from_env()
    cap = AttachedCDPCapture(cfg, input_dir=input_dir, keep_secrets=keep_secrets)
    try:
        return asyncio.run(cap.run_attached(attacker_cdp=attacker_cdp, victim_cdp=victim_cdp, url=url))
    except KeyboardInterrupt:
        print("\n[ALIS] Attached capture interrupted. Finalizing saved traffic...")
        cap._write_capture_summary()
        return cap.stats

# --- Capture index hardening contract -------------------------------------------------
def _capture_marker(envelope: dict[str, Any]) -> str:
    req = envelope.get("request", envelope)
    headers = req.get("headers") or {}
    body = req.get("body")
    seed = []
    for key in ("x-account-id", "x-user-id", "x-email", "x-session-id"):
        for hk, hv in headers.items():
            if hk.lower() == key:
                seed.append(f"{key}:{hv}")
    if isinstance(body, dict):
        for key in ("account_id", "user_id", "email", "username", "owner_id"):
            if body.get(key):
                seed.append(f"{key}:{body[key]}")
    if envelope.get("account_marker"):
        seed.append(str(envelope["account_marker"]))
    return hashlib.sha256(json.dumps(seed or headers, sort_keys=True, default=str).encode()).hexdigest()[:20]


def build_capture_index(items: list[dict[str, Any]], output_path: str | Path | None = None) -> dict[str, Any]:
    """Build CAPTURE_INDEX.json with role/profile/session pairing evidence.

    This is intentionally deterministic and conservative: roles come from explicit
    capture_role/role or account/session markers, paired_route_id is only assigned
    when attacker and victim hit the same normalized endpoint, and unknown roles
    are counted rather than silently guessed.
    """
    from alisx.nexus.request_envelope import route_key

    rows: list[dict[str, Any]] = []
    by_route: dict[str, set[str]] = {}
    for i, raw in enumerate(items):
        req = raw.get("request", raw)
        method = (req.get("method") or raw.get("method") or "GET").upper()
        url = req.get("url") or raw.get("url") or ""
        role = raw.get("capture_role") or raw.get("role") or raw.get("capture_context", {}).get("role") or "unknown"
        marker = raw.get("account_marker") or _capture_marker(raw)
        session_id = raw.get("session_id") or raw.get("auth_context_id") or f"session_{marker}"
        profile_id = raw.get("profile_id") or f"profile_{role}_{marker}"
        rk = route_key(url, method)
        by_route.setdefault(rk, set()).add(role)
        rows.append({
            "capture_id": raw.get("capture_id") or f"capture_{i}",
            "session_id": session_id,
            "role": role,
            "profile_id": profile_id,
            "account_marker": marker,
            "method": method,
            "url": url,
            "route_key": rk,
            "paired_route_id": None,
        })
    paired_keys = {rk for rk, roles in by_route.items() if {"attacker", "victim"}.issubset(roles)}
    for row in rows:
        if row["route_key"] in paired_keys:
            row["paired_route_id"] = "pair_" + hashlib.sha256(row["route_key"].encode()).hexdigest()[:16]
    pairable = [r for r in rows if r["role"] in {"attacker", "victim"}]
    paired_rate = sum(1 for r in pairable if r["paired_route_id"]) / max(1, len(pairable))
    unknown_role = sum(1 for r in rows if r["role"] == "unknown") / max(1, len(rows))
    score = max(0.0, min(1.0, (paired_rate * 0.7) + ((1.0 - unknown_role) * 0.3)))
    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "captures": rows,
        "metrics": {
            "paired_routes": paired_rate,
            "unknown_role": unknown_role,
            "capture_pair_score": score,
        },
    }
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(json.dumps(out, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return out
