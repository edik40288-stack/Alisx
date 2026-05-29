# ALIS X — Crumb Expander / Small Account Mode

Purpose: make the bot useful when accounts are empty, unverified, or have very little traffic.

Flow:
1. Extract tiny markers from any captured response: email, user_id, UUIDs, session/KYC/status fields, fee groups, notification settings.
2. Detect low-data or empty-account mode.
3. Create safe current-tab discovery tasks for pages that usually emit user-specific API traffic: settings, dashboard, wallet overview, transactions, affiliate, KYC/security/profile.
4. Feed those tasks into Evidence Chain Executor.
5. Chain Module Router maps each chain stage to concrete modules: baseline, no-auth/bad-auth, entity substitution, GraphQL, HPP/query drift, type confusion/format shift, impact readback.
6. TaskRunner validates as-is. If data is still weak, it reports CHECKED/PROTECTED/SUSPECT instead of pretending there is proof.

Important UI rule: do not refresh pages in a loop. Prefer current-tab SPA/link clicks and safe tabs/details. Use one controlled goto only as fallback.

Key flags:

```env
ALISX_CRUMB_EXPANDER=true
ALISX_SMALL_ACCOUNT_MODE=true
ALISX_VALIDATE_AS_IS_ON_LOW_DATA=true
ALISX_AUTO_DISCOVER_MARKER_FLOWS=true
ALISX_REBUILD_CHAINS_AFTER_DISCOVERY=true
ALISX_CHAIN_MODULE_ROUTER=true
ALISX_FINAL_CHAIN_TO_EVIDENCE=true
ALISX_FINAL_CHAIN_EXECUTION_PASS=true
ALISX_TASK_RUNNER_AFTER_FINAL=true
ALISX_UI_PREFER_CURRENT_TAB=true
ALISX_UI_NO_REFRESH_LOOP=true
ALISX_LIVE_SESSION_REFRESH=false
ALISX_REFRESH_BEFORE_ATTACK=false
ALISX_RECRAWL_KNOWN_ROUTES=false
```
