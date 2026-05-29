# Live Session Refresh

This stage fixes the common `REPLAY_FAILED` problem after `Ctrl+C`.

Instead of immediately replaying stale captured requests, ALIS reconnects to the already logged-in Chrome sessions over CDP, wires capture listeners again, reloads the current target tabs, revisits safe known UI routes, waits for XHR/API calls to refresh cookies/CSRF/session-bound state, and only then starts NEXUS/verify/auto-attack.

## Env

```env
ALISX_LIVE_SESSION_REFRESH=true
ALISX_RECRAWL_KNOWN_ROUTES=true
ALISX_REPLAY_IN_LIVE_PAGE=true
ALISX_LIVE_REFRESH_MAX_ROUTES=24
ALISX_LIVE_REFRESH_MAX_TABS=4
ALISX_LIVE_REFRESH_WAIT_MS=900
```

## Standalone

```powershell
python scripts/alisx.py live-refresh --input data/input --reports data/reports --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --keep-secrets
```

## Reports

```powershell
notepad .\data\reports\LIVE_SESSION_REFRESH.md
```
