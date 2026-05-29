# ALIS X — Step44 Mutation Knowledge Base

## Что сделано

Работа выполнена только внутри существующего mutation-слоя:

- `alisx/nexus/mutation/knowledge_base.py` — новая библиотека attack-cards / mutation knowledge base.
- `alisx/nexus/mutation/engine.py` — подключение библиотеки к существующему `run_mutation_engine`.
- `alisx/nexus/mutation/__init__.py` — экспорт KB API.
- `tests/nexus/test_mutation_knowledge_base.py` — регрессионные тесты.

Старые mutator’ы не удалялись. Они остаются атомами:

- `parameter_mutator.py`
- `json_shape_mutator.py`
- `header_mutator.py`
- `sequence_mutator.py`
- `timing_mutator.py`
- `graphql_engine/variable_mutator.py`

## Простыми словами

Раньше mutation layer в основном делал технические изменения запроса: поменять id, добавить поле, изменить header, повторить шаг.

Теперь внутри mutation layer добавлена база стратегических мутаций. Она генерирует не просто payload, а attack-card:

- какой класс бага проверяется;
- зачем эта mutation нужна;
- какой объект/роль/tenant/state участвует;
- какой readback нужен;
- какое доказательство должно быть собрано;
- почему без execution/replay/diff нельзя подтвердить баг.

## Новые attack-cards

1. `idor_bola` — object ownership boundary swap.
2. `tenant_isolation` — tenant/workspace context split.
3. `bfla_role_escalation` — role/capability replay.
4. `workflow_state_bypass` — forbidden state transition.
5. `graphql_authz` — GraphQL field/object authorization expansion.
6. `mass_assignment` — hidden server-side field assignment.
7. `parser_differential` — body parser differential without corrupting multipart.
8. `race_state_confusion` — bounded race/state window.

## MAX_POWER правило

Все ограничения привязаны к `ALISX_LAB_MAX_POWER`:

- `ALISX_LAB_MAX_POWER=1` — mutation KB генерирует шире, включает race/state-window карточки, больше вариантов на цель.
- выключен — база остаётся активной, но примерно в half-power режиме: меньше кандидатов, только более доказуемые/приоритетные карточки, без race-карточек.

## Что должно измениться

Mutation layer должен создавать меньше бессмысленных примитивов и больше сильных кандидатов с proof/readback контрактом.

Ожидаемый сдвиг:

```text
раньше: mutate request
теперь: understand boundary → choose attack card → mutate strategically → require readback/proof
```

## Проверки

Пройдено:

```text
python -m compileall -q alisx scripts tests
pytest tests/nexus/test_mutation_knowledge_base.py tests/nexus/test_step43_runtime_contracts.py tests/regression/test_step43_fast_runtime_contract_suite.py -q
# 15 passed
pytest tests/nexus -q
# 52 passed
```
