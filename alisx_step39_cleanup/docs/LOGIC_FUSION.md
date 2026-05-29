# ALIS Logic Fusion

Logic Fusion adds three connected layers:

1. **Scenario chaining** — groups captured traffic into business flows: auth, security, profile, KYC, wallet, transactions, affiliate, GraphQL.
2. **Safe state mutation planning** — suggests non-destructive checks such as partial-state reads, before/after snapshots, preview-only checks, no-op profile checks.
3. **Adaptive retry planning** — tells the next safe variation after `PROTECTED`, `REPLAY_FAILED`, or missing data.

It does not auto-submit dangerous actions. It turns captured traffic into beginner-readable proof cases and feeds Novice Mode scoring.

Run:

```powershell
python scripts/alisx.py logic --input data/input --top 12
```

With attach:

```powershell
python scripts/alisx.py attach --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --keep-secrets --analyze-on-exit --precision-hunter --guided-thinking --novice-mode --logic-fusion
```

Reports:

```powershell
notepad .\data\reports\LOGIC_FUSION.md
notepad .\data\reports\NOVICE_START_HERE.md
```
