# ALISX AI Advisor

Optional DeepSeek/OpenAI-compatible helper layer.

It is **not** the main executor and does not override local proof contracts. It ranks captured business-logic risks, explains suspicious flows, and suggests safe proof checks. All raw Authorization/Cookie/token-like values are redacted before prompts are sent.

## .env

```env
ALISX_AI_ADVISOR=false
ALISX_AI_AGGRESSION_LEVEL=2
ALISX_AI_ALLOW_NETWORK=true
ALISX_AI_TOP=35
ALISX_AI_TIMEOUT_SEC=45
ALISX_AI_MAX_TOKENS=1800
ALISX_AI_TEMPERATURE=0.1
DEEPSEEK_API_KEY=
DEEPSEEK_BASE_URL=https://api.deepseek.com
DEEPSEEK_MODEL=deepseek-reasoner
```

Aggression `0-6` changes how many and how deep safe hypotheses are prioritized. It does not enable destructive exploitation.

## Run

```powershell
python scripts/alisx.py ai-advisor --input data/input --reports data/reports --proofs data/proofs --top 35
```

With full-auto, set:

```env
ALISX_AI_ADVISOR=true
```

Reports:

```powershell
notepad .\data\reports\AI_ADVISOR.md
```
