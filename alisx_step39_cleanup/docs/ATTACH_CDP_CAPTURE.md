# ALIS X Attach CDP Capture

Use this mode when Google/OAuth blocks Playwright-launched Chromium as an unsafe browser.

In this mode you start two normal Chrome instances yourself, log in manually, and then ALIS attaches to both sessions over the Chrome DevTools Protocol (CDP). ALIS does not navigate your tabs by default; it only listens to API/XHR/GraphQL traffic and writes `data/input/*.json`.

## 1. Close normal Chrome first

On Windows, close all Chrome windows or run:

```powershell
taskkill /F /IM chrome.exe
```

## 2. Start attacker Chrome

```powershell
& "C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir="C:\alis_profiles\attacker" --new-window "$env:ALISX_TARGET_URL"
```

If Chrome is installed in a different folder, try:

```powershell
& "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir="C:\alis_profiles\attacker" --new-window "$env:ALISX_TARGET_URL"
```

## 3. Start victim Chrome

```powershell
& "C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9333 --user-data-dir="C:\alis_profiles\victim" --new-window "$env:ALISX_TARGET_URL"
```

Or local install path:

```powershell
& "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9333 --user-data-dir="C:\alis_profiles\victim" --new-window "$env:ALISX_TARGET_URL"
```

## 4. Log in manually

- First Chrome window/profile = attacker
- Second Chrome window/profile = victim

Log in to both accounts normally. The target URL is taken from `ALISX_TARGET_URL`; do not hardcode a target domain in commands.

## 5. Attach ALIS after both accounts are logged in

From the project folder, with `.venv` activated:

```powershell
python scripts/alisx.py attach --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --keep-secrets --analyze-on-exit
```

Then click through the target flows manually in both browsers.

When done, press `Ctrl+C` in the ALIS terminal. ALIS writes capture summary and runs NEXUS analysis if `--analyze-on-exit` is set.

## 6. Reports

```powershell
notepad .\data\input\_capture_summary.json
notepad .\data\reports\NEXUS_PLAN.md
notepad .\data\reports\NEXUS_COVERAGE_DEBT.md
notepad .\data\reports\NEXUS_INVARIANTS.md
```

## Important notes

- Do not use port `922` unless you intentionally start Chrome on that exact port. The default documented attacker port is `9222`.
- Keep the two `--user-data-dir` folders different, otherwise the two accounts can mix.
- Attach mode does not close your Chrome windows when stopped.
- By default attach mode does not open or navigate tabs. It listens to the sessions you already prepared.
