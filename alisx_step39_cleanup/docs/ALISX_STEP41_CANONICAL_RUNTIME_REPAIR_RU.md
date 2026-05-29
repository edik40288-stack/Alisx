# ALISX Step41 — Canonical runtime repair

Цель: исправить три реальные проблемы из forensic-разбора `data(2).zip` без добавления новых overlay-слоёв.

## 1. 401 на mutation/execution

Причина из forensic: baseline был живой, но mutation-кандидат уходил дальше без полного auth-envelope.

Исправлено в существующих файлах:

- `alisx/nexus/mutation/mutation_plan.py`
- `alisx/nexus/mutation/engine.py`
- `alisx/nexus/executor/execution_plan.py`
- `alisx/nexus/executor/engine.py`

Теперь `MutationTarget` хранит `baseline_request`, `auth_context`, `quality_flags`.
`enrich_candidate_contract()` принудительно привязывает к каждому `mutated_request` captured envelope:

- `cookie`
- `authorization`
- `csrf/xsrf`
- `tenant ctx`
- `remember hint`
- `source_request_id`
- `required_actor`
- `baseline_status`

Если executable mutation требует identity, но auth-envelope отсутствует, она получает `stage_gate.allowed=false` и `kill_reasons=["NO_AUTH_ENVELOPE"]`.

## 2. Proof-модули не доводили до CONFIRMED

Причина: много proof-адаптеров давали частичные сигналы, но не было жёсткой проверки единого маршрута:

`baseline → mutation → replay → cross-actor → diff → impact → DecisionEngine`

Исправлено в существующих proof_v3 файлах:

- `alisx/nexus/proof_v3/proof_contract.py`
- `alisx/nexus/proof_v3/engine.py`

Добавлены поля:

- `canonical_proof_flow`
- `stage_kill_reasons`

Теперь proof contract явно пишет, почему он не может быть доведён до решения:

- `BASELINE_NOT_SUCCESSFUL`
- `MUTATION_401`
- `REPLAY_UNSTABLE_OR_MISSING`
- `NO_OBSERVED_DIFF`
- `NO_CROSS_ACTOR_DIFF`
- `NO_IMPACT_EVIDENCE`

## 3. Мусор шёл дальше по pipeline

Guarded Executor теперь читает `stage_gate` из candidate evidence. Если `allowed=false`, он создаёт BLOCKED result до сети:

- `status=BLOCKED`
- `reason=<kill reasons>`
- `checks.blocked_before_network=true`

Это не скрывает проблему. Это сохраняет её в `EXECUTION_RESULTS.json` как точную причину остановки.

## Проверки

- `compileall`: PASS
- `tests/nexus`: 44 passed
- профильные proof/decision/runtime/outbound tests: 34 passed
- новые step41 tests: 3 passed

## Важная граница

Это не утверждение, что живой target больше никогда не вернёт 401.
Это исправляет системную лавину: mutation без auth-envelope больше не должна уходить в executor/replay как рабочая проверка.
