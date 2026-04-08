# Core vs Fallback

## Primary Runtime

These modules define the canonical runtime path:

- `aegis.engine.runtime.http_engine`
- `aegis.engine.observe.*`
- `aegis.engine.model.world_model`
- `aegis.engine.reason.hypothesis_generator`
- `aegis.engine.reason.hypothesis_ranker`
- `aegis.engine.validate.pipeline`
- `aegis.engine.validate.differential_oracle`
- `aegis.engine.validate.replay_harness`
- `aegis.engine.learn.semantic_learner`
- `aegis.shell.orchestrator`

## Shell

These modules run the engine but are not themselves the semantic core:

- `aegis.shell.cli`
- `aegis.shell.orchestrator`
- `aegis.shell.phases.*`
- `aegis.shell.workflows.*`

## Adapters

These modules extend or enrich the system without defining the canonical proof path:

- `aegis.adapters.specialists.*`
- `aegis.adapters.notifications.*`
- tool-facing helpers still exported through `aegis.core.*`

## Legacy or Fallback-Oriented Areas

These areas still exist for compatibility or non-primary paths:

- persona consensus flows
- older confidence-first or LLM-first branches
- legacy import facades under `aegis.core`, `aegis.observe`, `aegis.memory`, `aegis.notifications`, and `aegis.workflows`

## Knowledge Only

Not part of the product runtime surface:

- `wiki/`
- `research/`
