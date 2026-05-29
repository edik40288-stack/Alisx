# ALIS X — Step52 Proof Core consumes Evidence Contracts

## Цель
Шаг 5 из плана: не добавлять новый слой, а усилить существующий `proof_core_v3`, чтобы он читал уже существующий `EVIDENCE_CONTRACTS.json`.

## Что исправлено
Раньше final decision мог видеть `CONFIRMED`, а `proof_core_v3` оставался с `confirmed_count=0`, потому что proof_core строил контракты только из старых differential/mutation/ownership источников и не потреблял evidence-contract bridge.

Теперь `proof_core_v3`:

- читает `data/reports/EVIDENCE_CONTRACTS.json`;
- берёт только строки с `ready_for_decision=true` или confirmed/ready статусом;
- требует `execution_id`, `replay_id`, stable replay/evidence refs;
- строит replay-backed `ProofContract`;
- добавляет его в `confirmed_contracts`, если все обязательные proof-компоненты присутствуют.

## Что НЕ сделано
Новый proof engine не добавлялся. Изменён существующий `alisx/nexus/proof_v3/engine.py`.

## Жёсткий тест
`tests/regression/test_step52_proof_core_consumes_evidence_contracts.py`

Проверяет:

```text
evidence contract with ready_for_decision=true
→ proof_core_v3
→ confirmed_count == 1
→ confirmed contract contains execution_id + replay_id + evidence_refs
```

## Проверки

- `compileall alisx tests` — PASS
- `tests/regression/test_step46_evidence_contract_bridge.py` — PASS
- `tests/regression/test_step50_final_summary_counters.py` — PASS
- `tests/regression/test_step52_proof_core_consumes_evidence_contracts.py` — PASS
- `tests/nexus` — 57 passed
