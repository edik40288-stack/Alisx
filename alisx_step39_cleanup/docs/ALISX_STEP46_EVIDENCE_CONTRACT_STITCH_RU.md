# ALIS X Step46 — Evidence Contract Stitch

Что исправлено:

- Executor теперь после `EXECUTION_RESULTS.json` пишет общий контракт в `data/reports/EVIDENCE_CONTRACTS.json`.
- Replay теперь добавляет в тот же контракт `replay_id` и `replay_stable`.
- Proof Core v3 теперь добавляет `proof_id`, `proof_contract`, `impact`, `evidence_refs`.
- Final Decision bridge теперь читает `EVIDENCE_CONTRACTS.json` и передаёт DecisionEngine реальные `attempts` + `evidence_refs`.

Главная цель:

```text
candidate_id / mutation_id
→ execution_id
→ replay_id
→ proof_id
→ evidence_refs
→ DecisionEngine
```

Теперь final decision не должен получать пустые:

```text
attempts=[]
evidence_refs=[]
NO_EXECUTED_ATTEMPT_FOR_CONFIRMATION
```

если runtime реально выполнил запрос, replay стабилен и proof/evidence существуют.

Важно:

- Это не новый verifier.
- Это не bypass DecisionEngine.
- Это общий формат передачи уже существующих фактов между существующими стадиями.
- CONFIRMED всё равно выдаёт только `alisx.decisions.decision_engine.DecisionEngine`.

Проверки:

```powershell
pytest tests\regression\test_step46_evidence_contract_bridge.py -q
pytest tests\regression\test_step43_fast_runtime_contract_suite.py tests\regression\test_step46_evidence_contract_bridge.py -q
pytest tests\nexus -q
python -m compileall alisx
```
