# Business Logic Boost

This build adds three layers to make the bot less like a flat scanner and more like a flow-aware researcher.

## 1. Browser Action Agent
Creates fresh UI coverage from already attached Chrome sessions.

- level 1: plan only
- level 2: navigate safe captured routes
- level 3: record safe click candidates / safe route links
- level 4: inspect forms, links, buttons and state without submit

It does not press destructive submit/withdraw/delete/payment actions.

Report:

```powershell
notepad .\data\reports\BROWSER_ACTION_AGENT.md
```

## 2. Chain Builder
Builds business-logic chains from captured traffic:

`flow -> role -> state -> object ids -> likely attack templates`

Report:

```powershell
notepad .\data\reports\CHAIN_BUILDER.md
```

## 3. Adaptive Attack Planner
Ranks chains and decides which templates should be executed first.

Report:

```powershell
notepad .\data\reports\ADAPTIVE_ATTACK_PLANNER.md
```

## Main run

```powershell
python scripts/alisx.py attach --attacker-cdp http://127.0.0.1:9222 --victim-cdp http://127.0.0.1:9333 --keep-secrets --analyze-on-exit --full-auto --auto-attack --precision-hunter --guided-thinking --logic-fusion --ui-auto --ui-level 4 --chain-builder --adaptive-planner --browser-agent
```
