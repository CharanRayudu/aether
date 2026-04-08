# Runtime Flow

This document describes the primary execution path without the compatibility layers.

## Scan Flow

1. `aegis.shell.cli`
   Loads config, router, scope, and tool runner, then hands execution to the shell orchestrator.

2. `aegis.shell.orchestrator`
   Creates the runtime graph and drives the seven operational phases.

3. `aegis.engine.observe`
   - `native_crawler.py`
   - `auth_matrix.py`
   - `state_explorer.py`
   - `source_inferrer.py`
   - `backend_model_inferrer.py`

   Output: structured recon data plus source and backend inferences.

4. `aegis.engine.model`
   Maintains the world model and supporting state that the reasoning layer consumes.

5. `aegis.engine.reason`
   - `hypothesis_generator.py`
   - `hypothesis_ranker.py`
   - `variant_discovery.py`
   - `exploit_chain_planner.py`

   Output: ranked hypotheses, variants, and chain candidates.

6. `aegis.engine.validate`
   - `pipeline.py`
   - `differential_oracle.py`
   - `replay_harness.py`
   - `experiment_runner.py`
   - `partial_signal_tracker.py`

   Output: confirmed, refuted, or inconclusive results.

7. `aegis.engine.learn`
   - `episodic_memory.py`
   - `failure_taxonomy.py`
   - `technique_genealogy.py`
   - `semantic_learner.py`
   - `findings_db.py`
   - `knowledge_graph.py`

   Output: persisted scan memory and reusable rules for future scans.

## Shell and Adapter Roles

- `aegis.shell` is the operational shell around the engine
- `aegis.adapters` contains optional integrations, not the canonical runtime proof path
- Compatibility packages exist only to preserve old imports and should not be treated as the preferred entry points for new code
