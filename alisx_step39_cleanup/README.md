# ALIS NEXUS — Authorized Application Reasoning & Proof Engine

ALIS NEXUS is a clean, safety-gated bug-bounty research core. It is built to reason about modern REST/GraphQL applications instead of blindly replaying requests.

The old project behaved like a logger + replay verifier. NEXUS behaves like a model builder:

1. observes traffic,
2. extracts business objects,
3. maps ownership and endpoint capabilities,
4. mines invariants,
5. generates proof contracts,
6. rejects false positives,
7. reports exactly what can and cannot be proven.

It is not a destructive exploit kit. It is designed for explicit authorized testing with two controlled accounts.

## What makes NEXUS different

- It does not call public data a high severity bug.
- It does not confirm from HTTP 200 alone.
- It reasons about ownership, state, workflow, and impact.
- It produces coverage debt when the traffic is insufficient.
- It outputs proof contracts that require control request, attack request, expected denial, actual violation, and impact.

## Quick start

```powershell
python scripts/alisx.py doctor
python scripts/alisx.py nexus --input data/input --min-score 60
python scripts/alisx.py run --minutes 120 --min-score 60
```

Reports:

```powershell
notepad .\data\reports\NEXUS_EXHIBIT.md
notepad .\data\reports\NEXUS_PLAN.md
notepad .\data\reports\NEXUS_COVERAGE_DEBT.md
notepad .\data\reports\NEXUS_INVARIANTS.md
notepad .\data\reports\STATE.md
```

## Required traffic model

Use two authorized accounts:

- attacker/control account
- victim/control account

For best results, both accounts should cover:

- profile,
- KYC,
- wallet/accounts,
- transactions,
- affiliate/referrals,
- deposit/withdraw/payment flows,
- session/security settings.

## Safety gates

Set target domains and authorization flags in `.env` or environment variables:

```env
ALISX_TARGET_URL=http://127.0.0.1:8000
ALISX_AUTHORIZED_TESTING=true
ALISX_ACTIVE_MODE=false
ALISX_ALLOW_MUTATIONS=false
```

Mutating workflow tests remain behind explicit gates and should only be executed on owned test accounts in authorized scope.


## Dual browser capture

NEXUS now includes a live capture layer for two authorized browser profiles:

```powershell
pip install -r requirements.txt
python -m playwright install chromium
python scripts/alisx.py capture --url https://example.com --analyze-on-exit
```

Use one opened browser as attacker and the other as victim. Capture saves tagged envelopes into `data/input`, then NEXUS can build its object graph, invariants, hypotheses, and coverage debt from the captured traffic.

Read: `docs/DUAL_CAPTURE.md`.

## Novice Mode

For beginner-friendly triage after a capture:

```powershell
python scripts/alisx.py novice --input data/input --top 5 --min-score 25
python scripts/alisx.py run-best --input data/input --min-score 25
```

After attach:

```powershell
python scripts/alisx.py attach --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --keep-secrets --analyze-on-exit --precision-hunter --guided-thinking --novice-mode
```

Open:

```powershell
notepad .\data\reports\NOVICE_START_HERE.md
```

## Business Logic Boost build

Added:
- Browser Action Agent
- Chain Builder
- Adaptive Attack Planner

Main reports:
- `data/reports/BROWSER_ACTION_AGENT.md`
- `data/reports/CHAIN_BUILDER.md`
- `data/reports/ADAPTIVE_ATTACK_PLANNER.md`

See `docs/BUSINESS_LOGIC_BOOST.md`.
