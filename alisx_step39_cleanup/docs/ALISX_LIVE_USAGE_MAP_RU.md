# ALIS X — live usage map / cleanup report
## Статус
Это не новый runtime-слой. Это карта фактического использования и чистка лишних слоёв, добавленных поверх проекта в step36-step38.
## Факты по базе
- Python-файлов: 479
- Python-строк: 78998
- Модулей, напрямую вызываемых golden_pipeline через dynamic import: 96
- Модулей, достижимых из scripts + golden_pipeline по AST import graph: 178
- Модулей вне этого графа: 302

Важно: “вне графа” не равно “можно удалить”. В проекте есть CLI/env/manual optional modules, поэтому массовое удаление без runtime-прогона опасно.

## Что удалено/откачено
Удалены мои верхние дублирующие слои step36-step38, потому что они плодили параллельную auth/baseline-policy поверх уже существующих органов проекта:
- `alisx.core.baseline_quality`
- `alisx.core.fresh_auth_envelope`
- `tests/test_fresh_auth_envelope_resolver.py`
- `tests/test_strict_auth_polygon.py`

Также откатаны правки, которыми эти слои были подключены в существующие файлы:
- `alisx/capture/dual_browser.py`
- `alisx/executor/outbound_gateway.py`
- `alisx/nexus/active_hands.py`
- `alisx/nexus/active_verify.py`
- `alisx/nexus/replay/baseline_replayer.py`
- `alisx/nexus/replay/envelope_resolver.py`
- `alisx/nexus/request_envelope.py`

## Канонический позвоночник
Единый runtime-spine уже существует: `alisx/nexus/golden_pipeline.py`. Именно он должен быть главным владельцем порядка стадий.

## Модули, которые golden_pipeline вызывает напрямую
- `alisx.capture.target_bootstrap`
- `alisx.executor.unified_executor`
- `alisx.nexus.account_state_builder`
- `alisx.nexus.account_state_matrix`
- `alisx.nexus.active_verify`
- `alisx.nexus.adaptive_noise_suppression`
- `alisx.nexus.adaptive_planner`
- `alisx.nexus.adaptive_replay_rescue`
- `alisx.nexus.adaptive_strategy_engine`
- `alisx.nexus.ai_product_model`
- `alisx.nexus.ai_reasoning_orchestrator`
- `alisx.nexus.async_browser_stability`
- `alisx.nexus.boundary_ladder`
- `alisx.nexus.brain_to_hands_router`
- `alisx.nexus.browser_runtime`
- `alisx.nexus.bug_class_playbooks`
- `alisx.nexus.business_logic_director`
- `alisx.nexus.capability_graph`
- `alisx.nexus.chain_builder`
- `alisx.nexus.control_brain`
- `alisx.nexus.crumb_expander`
- `alisx.nexus.deep_scenario_library`
- `alisx.nexus.deterministic_replay_core`
- `alisx.nexus.differential`
- `alisx.nexus.empty_account_strategist`
- `alisx.nexus.enterprise_scenario_pack`
- `alisx.nexus.entity_warehouse`
- `alisx.nexus.env_policy`
- `alisx.nexus.evaluation`
- `alisx.nexus.execution_priority_planner`
- `alisx.nexus.executor`
- `alisx.nexus.final_chain_synthesizer`
- `alisx.nexus.graph`
- `alisx.nexus.graphql_engine`
- `alisx.nexus.graphql_operation_inventory`
- `alisx.nexus.guided_hunter`
- `alisx.nexus.high_order_business_logic`
- `alisx.nexus.human_paced_guard`
- `alisx.nexus.hypothesis_intuition_engine`
- `alisx.nexus.hypothesis_pool`
- `alisx.nexus.identity_lab`
- `alisx.nexus.impact_chain_engine`
- `alisx.nexus.live_replay_core`
- `alisx.nexus.living_context`
- `alisx.nexus.logic_fusion`
- `alisx.nexus.memory_v3`
- `alisx.nexus.micro_signal_hunter`
- `alisx.nexus.module_effectiveness`
- `alisx.nexus.module_registry`
- `alisx.nexus.mutation`
- `alisx.nexus.nervous_system_integrity`
- `alisx.nexus.noise_control`
- `alisx.nexus.novice_triage`
- `alisx.nexus.object_tracker`
- `alisx.nexus.offensive_curiosity_scorer`
- `alisx.nexus.organism_action_gate`
- `alisx.nexus.organism_architect`
- `alisx.nexus.organism_manifest`
- `alisx.nexus.ownership_lineage_engine`
- `alisx.nexus.ownership_precision_filter`
- `alisx.nexus.ownership_proof_engine`
- `alisx.nexus.paired_capture_guard`
- `alisx.nexus.pipeline_auditor`
- `alisx.nexus.post_capture_quality_gate`
- `alisx.nexus.precision_hunter`
- `alisx.nexus.prioritization`
- `alisx.nexus.production_readiness`
- `alisx.nexus.proof_completion_engine`
- `alisx.nexus.proof_convergence_engine`
- `alisx.nexus.proof_promotion_engine`
- `alisx.nexus.proof_summarizer`
- `alisx.nexus.proof_thread_strengthener`
- `alisx.nexus.proof_v3`
- `alisx.nexus.recon`
- `alisx.nexus.release_gate`
- `alisx.nexus.replay`
- `alisx.nexus.replay_reliability`
- `alisx.nexus.report_freshness_guard`
- `alisx.nexus.root_cause_engine`
- `alisx.nexus.route_memory_replay`
- `alisx.nexus.safe_confirmation_boundary`
- `alisx.nexus.scenario_engine`
- `alisx.nexus.state_graph_engine`
- `alisx.nexus.state_restoration`
- `alisx.nexus.state_violation`
- `alisx.nexus.strategic_memory`
- `alisx.nexus.super_operator`
- `alisx.nexus.target_intelligence`
- `alisx.nexus.target_profile_packs`
- `alisx.nexus.top3_direction_engine`
- `alisx.nexus.ui_automation`
- `alisx.nexus.unified_memory`
- `alisx.nexus.universal_exploit_core`
- `alisx.nexus.websocket_engine`
- `alisx.nexus.wide_hunter`
- `alisx.nexus.workflow`

## Дублирующиеся зоны, которые нельзя удалять вслепую

### auth — 7 модулей/файлов по имени
- `alisx.authority`
- `alisx.capture.auth_context`
- `alisx.core.policy_authority`
- `alisx.engines.authorization.__init__`
- `alisx.engines.authorization.engine`
- `alisx.engines.session_auth.__init__`
- `alisx.engines.session_auth.engine`

### session — 6 модулей/файлов по имени
- `alisx.capture.session_capture`
- `alisx.engines.session_auth.__init__`
- `alisx.engines.session_auth.engine`
- `alisx.nexus.identity_lab.session_store`
- `alisx.nexus.live_session_refresh`
- `alisx.nexus.workflow.workflow_session`

### replay — 27 модулей/файлов по имени
- `alisx.evidence.replay_memory`
- `alisx.executor.replay_executor`
- `alisx.executor.replay_fidelity`
- `alisx.executor.replay_healing`
- `alisx.executor.replay_kpi`
- `alisx.executor.replay_object_materializer`
- `alisx.nexus.adaptive_replay_rescue`
- `alisx.nexus.deterministic_replay_core`
- `alisx.nexus.live_replay_core`
- `alisx.nexus.proof_v3.replay_validator`
- `alisx.nexus.replay.__init__`
- `alisx.nexus.replay.baseline_replayer`
- `alisx.nexus.replay.cross_account_replayer`
- `alisx.nexus.replay.cross_role_replay`
- `alisx.nexus.replay.engine`
- `alisx.nexus.replay.envelope_resolver`
- `alisx.nexus.replay.foreign_object_detector`
- `alisx.nexus.replay.mutation_replayer`
- `alisx.nexus.replay.object_materializer`
- `alisx.nexus.replay.replay_case`
- `alisx.nexus.replay.replay_orchestrator`
- `alisx.nexus.replay.replay_stability`
- `alisx.nexus.replay.state_correlation`
- `alisx.nexus.replay_doctor`
- `alisx.nexus.replay_reliability`
- `alisx.nexus.route_memory_replay`
- `alisx.nexus.websocket_engine.ws_replay_planner`

### policy — 6 модулей/файлов по имени
- `alisx.core.env_policy`
- `alisx.core.policy_authority`
- `alisx.executor.execution_policy`
- `alisx.nexus.env_policy`
- `alisx.nexus.role_policy`
- `alisx.safety.policy`

### quality — 3 модулей/файлов по имени
- `alisx.knowledge.bug_class_quality`
- `alisx.nexus.post_capture_quality_gate`
- `alisx.organism.quality_gates`

### gate — 8 модулей/файлов по имени
- `alisx.core.safety_gate`
- `alisx.executor.outbound_gateway`
- `alisx.executor.safety_gate`
- `alisx.metrics.kpi_gate`
- `alisx.nexus.organism_action_gate`
- `alisx.nexus.post_capture_quality_gate`
- `alisx.nexus.release_gate`
- `alisx.organism.quality_gates`

### executor — 30 модулей/файлов по имени
- `alisx.executor.__init__`
- `alisx.executor.browser_executor`
- `alisx.executor.execution_policy`
- `alisx.executor.graphql_executor`
- `alisx.executor.http_executor`
- `alisx.executor.live_verifier`
- `alisx.executor.outbound_gateway`
- `alisx.executor.replay_executor`
- `alisx.executor.replay_fidelity`
- `alisx.executor.replay_healing`
- `alisx.executor.replay_kpi`
- `alisx.executor.replay_object_materializer`
- `alisx.executor.request_executor`
- `alisx.executor.safety_gate`
- `alisx.executor.unified_executor`
- `alisx.executor.websocket_executor`
- `alisx.nexus.advanced_active_executors`
- `alisx.nexus.before_after_state_executor`
- `alisx.nexus.evidence_chain_executor`
- `alisx.nexus.executor.__init__`
- `alisx.nexus.executor.engine`
- `alisx.nexus.executor.execution_plan`
- `alisx.nexus.executor.execution_result`
- `alisx.nexus.executor.rate_limiter`
- `alisx.nexus.executor.request_executor`
- `alisx.nexus.executor.scope_guard`
- `alisx.nexus.legacy_executor`
- `alisx.nexus.state_aware_chain_executor`
- `alisx.nexus.stateful_impact_executor`
- `alisx.nexus.unified_executor`

### verify — 1 модулей/файлов по имени
- `alisx.nexus.active_verify`

### proof — 28 модулей/файлов по имени
- `alisx.legacy_proof_migration`
- `alisx.nexus.ownership_proof_engine`
- `alisx.nexus.proof_completion_engine`
- `alisx.nexus.proof_convergence_engine`
- `alisx.nexus.proof_hardening`
- `alisx.nexus.proof_promotion_engine`
- `alisx.nexus.proof_summarizer`
- `alisx.nexus.proof_thread_strengthener`
- `alisx.nexus.proof_v3.__init__`
- `alisx.nexus.proof_v3.before_after_capture`
- `alisx.nexus.proof_v3.decision_engine`
- `alisx.nexus.proof_v3.engine`
- `alisx.nexus.proof_v3.evidence_store`
- `alisx.nexus.proof_v3.false_positive_killer`
- `alisx.nexus.proof_v3.impact_validator`
- `alisx.nexus.proof_v3.proof_contract`
- `alisx.nexus.proof_v3.replay_validator`
- `alisx.nexus.proof_v3.verifier_engines`
- `alisx.proof.__init__`
- `alisx.proof.identity_resolver`
- `alisx.proof.impact_classifier`
- `alisx.proof.impact_ledger`
- `alisx.proof.ownership_verifier`
- `alisx.proof.proof_bridge`
- `alisx.proof.proof_contracts`
- `alisx.proof.proof_core_v3`
- `alisx.proof.proof_promotion`
- `alisx.proof.proof_router`

### mutation — 15 модулей/файлов по имени
- `alisx.nexus.browser_runtime.dom_mutation_watcher`
- `alisx.nexus.memory_v3.mutation_history`
- `alisx.nexus.memory_v3.mutation_success_model`
- `alisx.nexus.mutation.__init__`
- `alisx.nexus.mutation.concurrency_runner`
- `alisx.nexus.mutation.engine`
- `alisx.nexus.mutation.header_mutator`
- `alisx.nexus.mutation.json_shape_mutator`
- `alisx.nexus.mutation.mutation_budget`
- `alisx.nexus.mutation.mutation_plan`
- `alisx.nexus.mutation.parameter_mutator`
- `alisx.nexus.mutation.sequence_mutator`
- `alisx.nexus.mutation.timing_mutator`
- `alisx.nexus.replay.mutation_replayer`
- `alisx.verification.mutation_campaign`

### browser — 22 модулей/файлов по имени
- `alisx.capture.dual_browser`
- `alisx.executor.browser_executor`
- `alisx.nexus.async_browser_stability`
- `alisx.nexus.autonomous_browser_explorer`
- `alisx.nexus.browser_agent`
- `alisx.nexus.browser_orchestration`
- `alisx.nexus.browser_runtime.__init__`
- `alisx.nexus.browser_runtime.client_guard_detector`
- `alisx.nexus.browser_runtime.csp_analyzer`
- `alisx.nexus.browser_runtime.dom_mutation_watcher`
- `alisx.nexus.browser_runtime.engine`
- `alisx.nexus.browser_runtime.fetch_tracer`
- `alisx.nexus.browser_runtime.frontend_route_mapper`
- `alisx.nexus.browser_runtime.js_hook_injector`
- `alisx.nexus.browser_runtime.live_instrumentor`
- `alisx.nexus.browser_runtime.postmessage_graph`
- `alisx.nexus.browser_runtime.preload_hook`
- `alisx.nexus.browser_runtime.runtime_event_stream`
- `alisx.nexus.browser_runtime.runtime_schema`
- `alisx.nexus.browser_runtime.storage_diff`
- `alisx.nexus.browser_runtime.token_leak_detector`
- `alisx.nexus.browser_runtime.websocket_tracer`

### capture — 10 модулей/файлов по имени
- `alisx.capture.__init__`
- `alisx.capture.auth_context`
- `alisx.capture.dual_browser`
- `alisx.capture.graphql_capture`
- `alisx.capture.request_collector`
- `alisx.capture.session_capture`
- `alisx.capture.target_bootstrap`
- `alisx.nexus.paired_capture_guard`
- `alisx.nexus.post_capture_quality_gate`
- `alisx.nexus.proof_v3.before_after_capture`

## Решение по authority
- Главный порядок стадий: `golden_pipeline.py`.
- Главный pre/post health: `post_capture_quality_gate.py`, `nervous_system_integrity.py`, `async_browser_stability.py`.
- Главная replay-реконструкция: `nexus/replay/envelope_resolver.py` + `nexus/replay/baseline_replayer.py`, без внешнего нового auth-layer.
- Главный executor path: `executor/unified_executor.py` + `executor/outbound_gateway.py`.
- Главная модель request: `nexus/request_envelope.py` и `core/models.py`.

## Что НЕ удалено
Не удалялись 302 потенциально недостижимых модуля, потому что статический граф не доказывает мёртвость в Python-проекте с dynamic import/env/CLI. Их надо удалять только после отдельной runtime-матрицы: `import ok`, `called by golden`, `called by CLI`, `report produced`, `tests cover`, `safe to delete`.
