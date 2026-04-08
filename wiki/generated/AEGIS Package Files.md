# AEGIS Package Files

**Back to [[File Index]]**

---

## Summary

- Source root: `aegis`
- Indexed files: 204

## Extension Breakdown

- ``.py`` : 193
- ``.json`` : 8
- ``.jsonl`` : 2
- ``.db`` : 1

## Top-Level Groups

- ``[root]`` : 2
- ``adapters`` : 25
- ``agents`` : 26
- ``core`` : 48
- ``data`` : 11
- ``engine`` : 47
- ``foundation`` : 9
- ``memory`` : 10
- ``notifications`` : 2
- ``observe`` : 8
- ``shell`` : 14
- ``workflows`` : 2

## File Manifest

### [root]

- ``aegis/__init__.py``
- ``aegis/cli.py``

### adapters

- ``aegis/adapters/__init__.py``
- ``aegis/adapters/notifications/__init__.py``
- ``aegis/adapters/notifications/notifier.py``
- ``aegis/adapters/nuclei_template_gen.py``
- ``aegis/adapters/oast_manager.py``
- ``aegis/adapters/personas.py``
- ``aegis/adapters/response_analyzer.py``
- ``aegis/adapters/specialists/__init__.py``
- ``aegis/adapters/specialists/api_agent.py``
- ``aegis/adapters/specialists/auth_bypass_agent.py``
- ``aegis/adapters/specialists/business_logic_agent.py``
- ``aegis/adapters/specialists/csrf_agent.py``
- ``aegis/adapters/specialists/idor_agent.py``
- ``aegis/adapters/specialists/jwt_session_agent.py``
- ``aegis/adapters/specialists/lfi_agent.py``
- ``aegis/adapters/specialists/open_redirect_agent.py``
- ``aegis/adapters/specialists/race_condition_agent.py``
- ``aegis/adapters/specialists/rce_agent.py``
- ``aegis/adapters/specialists/sqli_agent.py``
- ``aegis/adapters/specialists/ssrf_agent.py``
- ``aegis/adapters/specialists/xss_agent.py``
- ``aegis/adapters/specialists/xxe_agent.py``
- ``aegis/adapters/sploitus_client.py``
- ``aegis/adapters/tool_runner.py``
- ``aegis/adapters/waf_evasion.py``

### agents

- ``aegis/agents/__init__.py``
- ``aegis/agents/orchestrator.py``
- ``aegis/agents/personas/__init__.py``
- ``aegis/agents/phases/__init__.py``
- ``aegis/agents/phases/analysis_agent.py``
- ``aegis/agents/phases/exploit_agent.py``
- ``aegis/agents/phases/learn_agent.py``
- ``aegis/agents/phases/recon_agent.py``
- ``aegis/agents/phases/report_agent.py``
- ``aegis/agents/phases/scope_agent.py``
- ``aegis/agents/phases/validate_agent.py``
- ``aegis/agents/specialists/__init__.py``
- ``aegis/agents/specialists/api_agent.py``
- ``aegis/agents/specialists/auth_bypass_agent.py``
- ``aegis/agents/specialists/business_logic_agent.py``
- ``aegis/agents/specialists/csrf_agent.py``
- ``aegis/agents/specialists/idor_agent.py``
- ``aegis/agents/specialists/jwt_session_agent.py``
- ``aegis/agents/specialists/lfi_agent.py``
- ``aegis/agents/specialists/open_redirect_agent.py``
- ``aegis/agents/specialists/race_condition_agent.py``
- ``aegis/agents/specialists/rce_agent.py``
- ``aegis/agents/specialists/sqli_agent.py``
- ``aegis/agents/specialists/ssrf_agent.py``
- ``aegis/agents/specialists/xss_agent.py``
- ``aegis/agents/specialists/xxe_agent.py``

### core

- ``aegis/core/__init__.py``
- ``aegis/core/blast_radius.py``
- ``aegis/core/bulletin_board.py``
- ``aegis/core/causal_graph.py``
- ``aegis/core/chain_builder.py``
- ``aegis/core/confidence.py``
- ``aegis/core/consensus.py``
- ``aegis/core/context_compressor.py``
- ``aegis/core/differ.py``
- ``aegis/core/evidence_prober.py``
- ``aegis/core/exploit_chain_planner.py``
- ``aegis/core/http_engine.py``
- ``aegis/core/intel_engine.py``
- ``aegis/core/llm_router.py``
- ``aegis/core/nuclei_template_gen.py``
- ``aegis/core/oast_manager.py``
- ``aegis/core/partial_signal_tracker.py``
- ``aegis/core/planner_reflector.py``
- ``aegis/core/primitives/__init__.py``
- ``aegis/core/providers/__init__.py``
- ``aegis/core/providers/codex_provider.py``
- ``aegis/core/providers/openai_provider.py``
- ``aegis/core/providers/openrouter_provider.py``
- ``aegis/core/reasoning/__init__.py``
- ``aegis/core/reasoning/hypothesis_executor.py``
- ``aegis/core/reasoning/hypothesis_generator.py``
- ``aegis/core/reasoning/hypothesis_ranker.py``
- ``aegis/core/reasoning/semantic_differ.py``
- ``aegis/core/reasoning/variant_discovery.py``
- ``aegis/core/recon_ranker.py``
- ``aegis/core/response_analyzer.py``
- ``aegis/core/scope.py``
- ``aegis/core/secondary_validator.py``
- ``aegis/core/session_manager.py``
- ``aegis/core/sploitus_client.py``
- ``aegis/core/tool_runner.py``
- ``aegis/core/validation/__init__.py``
- ``aegis/core/validation/differential_oracle.py``
- ``aegis/core/validation/experiment_runner.py``
- ``aegis/core/validation/pipeline.py``
- ``aegis/core/validation/replay_harness.py``
- ``aegis/core/waf_evasion.py``
- ``aegis/core/world_model/__init__.py``
- ``aegis/core/world_model/app_state_model.py``
- ``aegis/core/world_model/auth_boundary_graph.py``
- ``aegis/core/world_model/data_flow_tracker.py``
- ``aegis/core/world_model/protocol_analyzer.py``
- ``aegis/core/world_model/trust_boundary_mapper.py``

### data

- ``aegis/data/app_state_model.json``
- ``aegis/data/audit.jsonl``
- ``aegis/data/auth_boundaries.json``
- ``aegis/data/causal_graph.json``
- ``aegis/data/data_flows.json``
- ``aegis/data/findings.db``
- ``aegis/data/hunt_journal.jsonl``
- ``aegis/data/knowledge_graph.json``
- ``aegis/data/patterns.json``
- ``aegis/data/technique_genealogy.json``
- ``aegis/data/trust_boundaries.json``

### engine

- ``aegis/engine/__init__.py``
- ``aegis/engine/learn/__init__.py``
- ``aegis/engine/learn/episodic_memory.py``
- ``aegis/engine/learn/failure_taxonomy.py``
- ``aegis/engine/learn/findings_db.py``
- ``aegis/engine/learn/hunt_journal.py``
- ``aegis/engine/learn/knowledge_graph.py``
- ``aegis/engine/learn/semantic_learner.py``
- ``aegis/engine/learn/skill_store.py``
- ``aegis/engine/learn/technique_genealogy.py``
- ``aegis/engine/learn/vector_store.py``
- ``aegis/engine/model/__init__.py``
- ``aegis/engine/model/world_model/__init__.py``
- ``aegis/engine/model/world_model/app_state_model.py``
- ``aegis/engine/model/world_model/auth_boundary_graph.py``
- ``aegis/engine/model/world_model/data_flow_tracker.py``
- ``aegis/engine/model/world_model/protocol_analyzer.py``
- ``aegis/engine/model/world_model/trust_boundary_mapper.py``
- ``aegis/engine/observe/__init__.py``
- ``aegis/engine/observe/auth_matrix.py``
- ``aegis/engine/observe/backend_model_inferrer.py``
- ``aegis/engine/observe/endpoint_ranker.py``
- ``aegis/engine/observe/git_history_analyzer.py``
- ``aegis/engine/observe/js_source_analyzer.py``
- ``aegis/engine/observe/native_crawler.py``
- ``aegis/engine/observe/source_inferrer.py``
- ``aegis/engine/observe/state_explorer.py``
- ``aegis/engine/reason/__init__.py``
- ``aegis/engine/reason/exploit_chain_planner.py``
- ``aegis/engine/reason/hypothesis_executor.py``
- ``aegis/engine/reason/hypothesis_generator.py``
- ``aegis/engine/reason/hypothesis_ranker.py``
- ``aegis/engine/reason/primitive_composer.py``
- ``aegis/engine/reason/self_correction.py``
- ``aegis/engine/reason/semantic_differ.py``
- ``aegis/engine/reason/spec_gap_detector.py``
- ``aegis/engine/reason/variant_discovery.py``
- ``aegis/engine/runtime/__init__.py``
- ``aegis/engine/runtime/http_engine.py``
- ``aegis/engine/runtime/session_manager.py``
- ``aegis/engine/validate/__init__.py``
- ``aegis/engine/validate/differential_oracle.py``
- ``aegis/engine/validate/experiment_runner.py``
- ``aegis/engine/validate/partial_signal_tracker.py``
- ``aegis/engine/validate/pipeline.py``
- ``aegis/engine/validate/replay_harness.py``
- ``aegis/engine/validate/secondary_validator.py``

### foundation

- ``aegis/foundation/__init__.py``
- ``aegis/foundation/config.py``
- ``aegis/foundation/llm_router.py``
- ``aegis/foundation/primitives/__init__.py``
- ``aegis/foundation/providers/__init__.py``
- ``aegis/foundation/providers/codex_provider.py``
- ``aegis/foundation/providers/openai_provider.py``
- ``aegis/foundation/providers/openrouter_provider.py``
- ``aegis/foundation/scope.py``

### memory

- ``aegis/memory/__init__.py``
- ``aegis/memory/episodic_memory.py``
- ``aegis/memory/failure_taxonomy.py``
- ``aegis/memory/findings_db.py``
- ``aegis/memory/hunt_journal.py``
- ``aegis/memory/knowledge_graph.py``
- ``aegis/memory/semantic_learner.py``
- ``aegis/memory/skill_store.py``
- ``aegis/memory/technique_genealogy.py``
- ``aegis/memory/vector_store.py``

### notifications

- ``aegis/notifications/__init__.py``
- ``aegis/notifications/notifier.py``

### observe

- ``aegis/observe/__init__.py``
- ``aegis/observe/auth_matrix.py``
- ``aegis/observe/backend_model_inferrer.py``
- ``aegis/observe/endpoint_ranker.py``
- ``aegis/observe/js_source_analyzer.py``
- ``aegis/observe/native_crawler.py``
- ``aegis/observe/source_inferrer.py``
- ``aegis/observe/state_explorer.py``

### shell

- ``aegis/shell/__init__.py``
- ``aegis/shell/cli.py``
- ``aegis/shell/orchestrator.py``
- ``aegis/shell/personas/__init__.py``
- ``aegis/shell/phases/__init__.py``
- ``aegis/shell/phases/analysis_agent.py``
- ``aegis/shell/phases/exploit_agent.py``
- ``aegis/shell/phases/learn_agent.py``
- ``aegis/shell/phases/recon_agent.py``
- ``aegis/shell/phases/report_agent.py``
- ``aegis/shell/phases/scope_agent.py``
- ``aegis/shell/phases/validate_agent.py``
- ``aegis/shell/workflows/__init__.py``
- ``aegis/shell/workflows/worker.py``

### workflows

- ``aegis/workflows/__init__.py``
- ``aegis/workflows/worker.py``
