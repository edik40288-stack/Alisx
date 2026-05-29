# ALIS NEXUS No-Money Hunter

This mode extends active verification for fresh accounts with no KYC, no deposits, and no transaction history.

It adds:

- profile/session/security surface ranking
- wallet/account/deposit-preview/withdraw-form coverage
- affiliate/referral hunting
- GraphQL read surface extraction
- JS hidden endpoint/route mining
- business-logic risk ranking for owner/status/role/verified fields
- proof paths for auth boundary, ownership, no-op mass assignment, idempotency, and state transition bugs

Run as usual:

```powershell
python scripts/alisx.py attach --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --keep-secrets --analyze-on-exit --verify-top 40
```

After Ctrl+C read:

```powershell
notepad .\data\reports\NO_MONEY_HUNTER.md
notepad .\data\reports\NEXUS_VERIFIED.md
```

The no-money report is not a vulnerability report by itself. It is a ranked map of what can be attacked safely on fresh accounts, plus proof strategies.
