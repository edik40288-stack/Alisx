# ALIS NEXUS Dual Browser Capture

This layer connects the NEXUS reasoning core to two live browser profiles:

- attacker profile
- victim profile

You log into both manually, click through the application, and the capture layer writes tagged traffic envelopes into `data/input`.

## Install

```powershell
pip install -r requirements.txt
python -m playwright install chromium
```

## Required environment

```env
ALISX_TARGET_DOMAINS=example.com,api.example.com
ALISX_AUTHORIZED_TESTING=true
ALISX_TARGET_URL=https://example.com
```

## Run capture

```powershell
python scripts/alisx.py capture --url https://example.com --analyze-on-exit
```

Two browser windows open. Use one as attacker and one as victim. Log in manually and visit the important flows:

- profile
- KYC
- wallet/accounts
- transactions
- affiliate/referrals
- deposit/withdraw/payment flows
- session/security settings

Stop with `Ctrl+C`. NEXUS will then analyze captured traffic when `--analyze-on-exit` is used.

## Secret handling

By default, auth/cookie headers are redacted in saved envelopes. This is safer for sharing and review, but active replay cannot reuse redacted secrets.

For local authorized replay only, use:

```powershell
python scripts/alisx.py capture --url https://example.com --keep-secrets --analyze-on-exit
```

Do not share files captured with `--keep-secrets`.

## Analyze existing capture

```powershell
python scripts/alisx.py capture-plan --input data/input --min-score 60
```

Reports:

```powershell
notepad .\data\reports\NEXUS_PLAN.md
notepad .\data\reports\NEXUS_COVERAGE_DEBT.md
notepad .\data\reports\NEXUS_INVARIANTS.md
```
