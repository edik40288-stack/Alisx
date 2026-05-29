# ALIS X Precision Hunter

This mode connects six missing layers into one pipeline:

1. **CDP-native replay** — replays requests inside the same live Chrome context when CDP endpoints are supplied.
2. **Replay validation first** — original request must match captured status before any proof template runs.
3. **State and flow engine** — builds role-specific flow chains and coverage debt.
4. **Object ownership graph** — maps UUIDs/objects to attacker, victim, or shared/ambiguous ownership.
5. **Mutation intelligence** — classifies critical fields and only proposes safe proof mutations.
6. **Safe proof attack engine** — auth matrix, ownership swap, GraphQL read boundary, pagination/parameter proof checks.

It is designed for authorized bug bounty proof-of-access. Destructive actions, payments, withdrawal, password/MFA mutation, KYC changes, and deletes are not executed.

## Run after attach capture

```powershell
python scripts/alisx.py attach --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --keep-secrets --analyze-on-exit --precision-hunter --precision-top 120 --precision-min-score 25
```

## Run on existing input

```powershell
python scripts/alisx.py precision --input data/input --reports data/reports --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --top 120 --min-score 25
```

## Reports

- `data/reports/PRECISION_HUNTER.md`
- `data/reports/PRECISION_HUNTER.json`

Verdicts:

- `CONFIRMED_ACCESS_PROOF` — minimal proof that a boundary opened.
- `SUSPECT` — private-looking response or state mismatch requiring manual confirmation.
- `PROTECTED` — guard behaved correctly.
- `REPLAY_FAILED` — original browser-native replay did not match captured request; attack skipped.
- `SKIPPED` — missing data, no IDs, or unsafe mutation.
