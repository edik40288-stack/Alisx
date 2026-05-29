# ALIS X — Step45 Mutation KB Max Depth

Цель: усилить только существующий слой `alisx/nexus/mutation`, не создавать новый внешний pipeline и не удалять старые mutator'ы.

## Что изменено

1. Старые mutator'ы оставлены как атомы: parameter/json/header/sequence/timing/graphql.
2. `knowledge_base.py` усилен до program-level mutation KB.
3. Добавлены новые attack-cards уровня приложения:
   - cross-surface API parity break;
   - identity/session/workspace context desync;
   - challenge/token lifecycle abuse;
   - export/preview leakage;
   - token/API-key/private secret exposure;
   - audit/event lineage tamper.
4. Добавлен синтез attack-programs, а не только одиночных request mutations.
5. Каждая новая program-mutation несёт:
   - `attack_program`;
   - `sequence_request_ids`;
   - `readback_required`;
   - `readback_plan`;
   - `proof_recipe`;
   - `expected_impact`;
   - auth-binding после enrichment.
6. `MAX_POWER` управляет шириной генерации:
   - включён: больше program candidates, race/state-window, глубокие surface/context chains;
   - выключен: KB остаётся активной, но режет ширину и оставляет более доказуемые кандидаты.

## Что это даёт простыми словами

Раньше mutation слой в основном думал: “поменять поле/ID/header”.

Теперь он может думать: “есть workspace switch, потом sensitive route; проверим stale context”, “есть web и mobile API для одного действия; проверим parity break”, “есть start/verify challenge; проверим lifecycle abuse”, “есть export/preview/debug route; проверим private marker leak”.

То есть мутации стали ближе к сценариям реальных багов: object + role + state + surface + readback + proof.

## Проверки

- `python -m compileall -q alisx tests` — PASS
- `pytest tests/nexus -q` — 54 passed
- `pytest tests/nexus/test_mutation_knowledge_base.py tests/nexus/test_step45_mutation_kb_max_depth.py tests/nexus/test_step43_runtime_contracts.py tests/regression/test_step43_fast_runtime_contract_suite.py -q` — 17 passed
