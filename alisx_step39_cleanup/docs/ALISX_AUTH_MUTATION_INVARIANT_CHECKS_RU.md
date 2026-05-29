# ALIS X — проверки 401/auth/mutation по всему pipeline

Цель: ловить не симптом `401 Unauthorized` в терминале, а точное место, где плохой запрос, неправильный actor/session или потерянный envelope прошли в следующий этап.

## Инварианты по этапам

1. **Capture**
   - 401/403 можно сохранять только как diagnostic/boundary evidence.
   - 401/403 нельзя помечать как executable, baseline, candidate, high_value для mutation/replay.
   - У каждого auth-запроса должен быть actor/role.

2. **Session/Auth context**
   - Cookie/header/csrf/tenant/body должны храниться как один envelope.
   - Attacker и victim не могут иметь один и тот же session-cookie fingerprint, кроме явно отмеченного shared/public context.
   - Fresh context должен браться из последнего успешного 2xx/3xx запроса того же actor.

3. **Adaptive filtering / quality gate**
   - High-value route со статусом 401/403 не должен проходить как mutation seed.
   - Если filtered_input содержит 401/403 как seed — это BLOCKER.

4. **Model / graph / cortex**
   - Graph может помнить 401/403 как boundary, но не как successful capability.
   - Capability не может строиться из unauthorized response.

5. **Mutation engine**
   - Mutation seed обязан иметь successful baseline.
   - Mutation должна наследовать actor-envelope целиком, а не только URL.
   - GraphQL mutation не имеет права терять body/query/variables.

6. **Executor / outbound gateway**
   - Перед отправкой должен быть известен actor, envelope source, status of baseline, csrf/tenant freshness.
   - Если fresh envelope отсутствует — не стрелять вслепую; писать NO_FRESH_AUTH_CONTEXT.

7. **Replay harness**
   - Baseline и cross-account request не могут иметь headers={} и body=null, если исходный запрос был POST/GraphQL.
   - Replay не может использовать 401/403 как baseline.
   - Replay должен объяснять каждую 401: expired session / wrong actor / missing csrf / expected boundary / target policy.

8. **Proof / decision**
   - 401/403 не может быть доказательством impact сам по себе.
   - Confirmed возможен только если был executed attempt и наблюдаемый impact, а не просто boundary denial.

9. **Reports**
   - В отчёте должно быть видно: где родился 401, кто actor, какой envelope, какой resolver, почему request был разрешён.

## Добавленный инструмент

`tools/alisx_runtime_invariant_audit.py`

Команда после запуска платформы:

```powershell
python tools\alisx_runtime_invariant_audit.py --data-dir data
```

Он пишет результат сюда:

`data/reports/RUNTIME_AUTH_MUTATION_INVARIANTS.json`

Коды, которые важны:

- `BAD_AUTH_USED_AFTER_CAPTURE` — 401/403 дошёл до mutation/replay/proof как рабочий baseline.
- `ACTOR_COOKIE_MIXING` — attacker/victim смешали session material.
- `BODY_LOST_IN_EXECUTABLE_STAGE` — POST/GraphQL потерял body/query/variables.
- `EXECUTABLE_WITHOUT_AUTH_MATERIAL` — executable/replay запись успешная, но без видимого auth/session material.
- `MISSING_EXPECTED_ARTIFACT` — этап pipeline не оставил ожидаемый runtime artifact.

Эти проверки не чинят проект. Они специально только ломают прогон, если pipeline снова начинает врать сам себе.
