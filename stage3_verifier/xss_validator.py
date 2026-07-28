from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .context import host_allowed


@dataclass
class XSSResult:
    confirmed: bool
    payload: str
    url: str
    reason: str = ""


class XSSValidator:
    def __init__(self, allowed_hosts: list[str] | None = None):
        self.allowed_hosts = allowed_hosts or []

    async def validate(self, url: str, payload: str, session_secrets: dict[str, Any], wait_ms: int = 2000) -> XSSResult:
        if self.allowed_hosts and not host_allowed(url, self.allowed_hosts):
            return XSSResult(False, payload, url, "scope_violation")
        try:
            from playwright.async_api import async_playwright
        except Exception:
            return XSSResult(False, payload, url, "playwright_not_installed")
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            context = await browser.new_context()
            cookies = session_secrets.get("cookies") or []
            if isinstance(cookies, list) and cookies:
                try:
                    await context.add_cookies(cookies)
                except Exception:
                    pass
            page = await context.new_page()
            dialog_triggered = False

            async def on_dialog(dialog):
                nonlocal dialog_triggered
                dialog_triggered = True
                await dialog.dismiss()

            page.on("dialog", on_dialog)
            try:
                await page.goto(url.replace("{payload}", payload), timeout=15000)
                await page.wait_for_timeout(wait_ms)
            except Exception as exc:
                await browser.close()
                return XSSResult(False, payload, url, f"browser_error:{exc}")
            await browser.close()
            return XSSResult(dialog_triggered, payload, url, "dialog_triggered" if dialog_triggered else "no_dialog")
