# ALIS X — Step 53 Status Consistency

Цель шага 6: убрать противоречие, когда final decision говорит `CONFIRMED`, а proof/evidence contract остаётся `proof_confirmed=false` или без единого статуса.

## Что изменено

Без нового слоя. Усилены существующие места:

- `alisx/core/evidence_contract.py`
  - добавлен единый статусный поток: `HYPOTHESIS → EXECUTED → REPLAY_STABLE → PROOF_READY → CONFIRMED`;
  - каждый evidence contract теперь получает `unified_status` и `verification_stage`;
  - если `decision_status=CONFIRMED`, contract обязан иметь `proof_confirmed=true`, иначе статус понижается до `PROOF_READY`.

- `alisx/reporting/runtime_confirmation_bridge.py`
  - когда DecisionEngine подтверждает evidence contract, решение синхронизируется обратно в этот же contract;
  - contract получает `decision_status=CONFIRMED`, `proof_confirmed=true`, `final_decision`, `unified_status=CONFIRMED`.

## Что это исправляет

Раньше могло быть:

```text
FINAL_DECISIONS: CONFIRMED
PROOF_CORE/EVIDENCE_CONTRACTS: proof_confirmed=false
summary: противоречивые counters
```

Теперь для одного candidate нельзя честно получить `CONFIRMED`, если proof/evidence chain не синхронизирован.

## Жёсткие тесты

Добавлен:

`tests/regression/test_step53_status_consistency.py`

Проверяет:

1. `CONFIRMED` candidate не может иметь `proof_confirmed=false`.
2. Evidence contract проходит единый статусный поток:
   - после execution: `EXECUTED`;
   - после stable replay: `REPLAY_STABLE`;
   - после proof+decision: `CONFIRMED`.

## Проверки

- `compileall alisx tests` — PASS
- `tests/regression/test_step46_evidence_contract_bridge.py` — PASS
- `tests/regression/test_step52_proof_core_consumes_evidence_contracts.py` — PASS
- `tests/regression/test_step53_status_consistency.py` — PASS
- `tests/nexus` — PASS (`57 passed`)

Полный `pytest -q` в контейнере был запущен, но не был завершён в текущем tool-сеансе из-за долгого выполнения; явных fail до остановки не было видно. Для полного закрытия надо запускать локально.
