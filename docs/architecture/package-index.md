# Package Index

## Preferred Runtime Namespaces

| Package | Purpose | Status |
|---|---|---|
| `aegis.foundation` | Config, scope, provider routing, primitives | primary |
| `aegis.engine.observe` | Discovery and inference | primary |
| `aegis.engine.model` | Structured target understanding | primary |
| `aegis.engine.reason` | Hypothesis generation, ranking, variants, chains | primary |
| `aegis.engine.validate` | Canonical proof pipeline | primary |
| `aegis.engine.learn` | Persistence, memory, rule synthesis | primary |
| `aegis.shell` | CLI, orchestrator, phases, workflows | primary |
| `aegis.adapters` | Specialists, notifications, optional integrations | adapter |

## Compatibility Facades

| Package | Redirects To | Status |
|---|---|---|
| `aegis.core` | `aegis.foundation` plus compatibility exports into engine/adapters | compatibility |
| `aegis.agents` | `aegis.shell` and `aegis.adapters.specialists` | compatibility |
| `aegis.observe` | `aegis.engine.observe` | compatibility |
| `aegis.memory` | `aegis.engine.learn` | compatibility |
| `aegis.notifications` | `aegis.adapters.notifications` | compatibility |
| `aegis.workflows` | `aegis.shell.workflows` | compatibility |

## Human Navigation Priority

When reading the repo fresh, start here:

1. `docs/architecture/system-map.md`
2. `docs/architecture/runtime-flow.md`
3. `docs/architecture/core-vs-fallback.md`
4. `aegis/shell/orchestrator.py`
5. `aegis/engine/reason/hypothesis_generator.py`
