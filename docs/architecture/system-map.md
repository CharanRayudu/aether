# System Map

AEGIS is organized around one canonical runtime loop:

`observe -> model -> hypothesize -> validate -> learn`

The repo now expresses that loop through four runtime namespaces:

- `aegis.foundation`: shared configuration, scope, provider, and primitive infrastructure
- `aegis.engine`: native runtime path and semantic reasoning core
- `aegis.shell`: CLI, orchestrator, phases, and durable workflows
- `aegis.adapters`: optional integrations such as specialists, notifications, and tool-facing helpers

The old package names remain in place as compatibility facades:

- `aegis.core`
- `aegis.agents`
- `aegis.observe`
- `aegis.memory`
- `aegis.notifications`
- `aegis.workflows`

Those facades preserve imports while the new structure becomes the primary navigation surface.

## Runtime Spine

1. `aegis.shell.cli` starts scans, hunts, workers, or daemon workflows
2. `aegis.shell.orchestrator` wires the system and runs the seven operational phases
3. `aegis.engine.observe` discovers and enriches the target surface
4. `aegis.engine.model` stores the structured target understanding
5. `aegis.engine.reason` generates, ranks, and expands hypotheses
6. `aegis.engine.validate` proves or rejects findings through the canonical validation path
7. `aegis.engine.learn` persists outcomes and synthesizes reusable rules

## Repo Zones

- `aegis/`: product runtime code
- `tests/`: product verification
- `docs/`: architecture and user docs
- `wiki/`: knowledge base and generated manifests
- `research/`: raw corpus and external references
- `scripts/`: maintenance and indexing helpers

Runtime artifacts such as `logs/`, `.tmp_test_runs/`, and `pytest-cache-files-*` are intentionally treated as operational byproducts.
