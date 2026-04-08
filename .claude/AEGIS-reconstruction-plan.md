# AEGIS File Organization and Indexing Restructure Plan

## Summary
Reorganize the repo in **incremental, behavior-preserving phases** around one canonical architecture:

`observe -> model -> hypothesize -> validate -> learn`

The target shape is:
- **`aegis/foundation`**: config, providers, scope, shared primitives
- **`aegis/engine`**: native runtime path and semantic reasoning core
- **`aegis/shell`**: CLI, orchestrator, phases, workflows
- **`aegis/adapters`**: optional tools, specialists, notifications, external integrations

Keep `wiki/` and `research/` in this repo, but explicitly classify them as a separate **knowledge/corpus zone**, not part of the runtime package surface. Preserve all existing behavior and imports throughout the rollout.

## Implementation Changes
### 1. Establish canonical repo zones before moving code
- Make the root README define six zones: `aegis/`, `tests/`, `docs/`, `wiki/`, `research/`, `scripts/`.
- Treat `logs/`, `.tmp_test_runs/`, and `pytest-cache-files-*` as runtime artifacts only; exclude them from navigation docs and test discovery.
- Add pytest scoping so product test runs only collect from `tests/` and ignore `research/`, `wiki/`, runtime artifacts, and caches.

### 2. Add a real architecture/index layer
- Create `docs/architecture/` with:
  - `system-map.md`
  - `runtime-flow.md`
  - `package-index.md`
  - `core-vs-fallback.md`
  - `decision-log.md`
- Add a machine-readable `docs/architecture/index.yaml` classifying every major package/module by:
  - `zone`
  - `role`
  - `status` (`primary`, `fallback`, `adapter`, `legacy`)
  - `runtime_critical`
- Add short package READMEs for major runtime areas so each answers:
  - purpose
  - primary path
  - fallback/adapter path
  - most important modules

### 3. Introduce the target package taxonomy with compatibility facades
- Create new namespaces:
  - `aegis/foundation`
  - `aegis/engine`
  - `aegis/shell`
  - `aegis/adapters`
- Keep current public imports working by turning old packages into compatibility facades:
  - `aegis.core.*`
  - `aegis.agents.*`
  - `aegis.observe.*`
  - `aegis.memory.*`
  - `aegis.notifications.*`
  - `aegis.workflows.*`
- Preserve the CLI entrypoint and package name:
  - `aegis`
  - `aegis.cli:main`
- No symbol renames in the first restructure pass; only re-export through compatibility modules.

### 4. Move files in low-risk clusters, not one big bang
Implement in this exact order:

1. **Index and docs phase**
   - add architecture docs
   - add package READMEs
   - add module role labels in top docstrings (`Core Runtime`, `Shell`, `Adapter`, `Legacy/Fallback`)

2. **Foundation phase**
   - move config, scope, provider, shared primitive modules into `aegis/foundation`
   - keep `aegis.core` re-exporting them

3. **Engine phase**
   - move the native runtime spine into `aegis/engine`
   - target grouping:
     - `engine/observe`
     - `engine/model`
     - `engine/reason`
     - `engine/validate`
     - `engine/learn`
     - `engine/runtime` for HTTP/session primitives that sit on the runtime path
   - keep old imports re-exported from `aegis.core`, `aegis.observe`, and `aegis.memory`

4. **Shell phase**
   - move CLI, orchestrator, and phase orchestration into `aegis/shell`
   - keep `aegis.agents` and `aegis.workflows` as facades

5. **Adapters phase**
   - move specialists, notifications, tool-facing helpers, and optional sweep/integration modules into `aegis/adapters`
   - keep specialist entrypoints and factories stable through re-exports

6. **Cleanup phase**
   - once all internal imports point to the new namespaces, keep old facades thin and documented as compatibility layers
   - do not remove facades in this plan; deprecation can be a later plan

### 5. Define the runtime/file-role map explicitly
Use these classifications consistently:
- **Primary runtime**
  - native HTTP/session
  - world model
  - reasoning
  - validation
  - learning
- **Shell**
  - CLI
  - orchestrator
  - phase agents
  - workflows
- **Adapters**
  - specialists
  - external tool integrations
  - notifications
  - optional sweep/template generation
- **Legacy/Fallback**
  - persona consensus
  - older confidence-first or LLM-first paths that are no longer central
- **Knowledge-only**
  - `wiki/`
  - `research/`

## Public APIs / Interfaces
- Keep all existing import paths working during and after the restructure:
  - `aegis.core.*`
  - `aegis.agents.*`
  - `aegis.observe.*`
  - `aegis.memory.*`
  - `aegis.notifications.*`
  - `aegis.workflows.*`
- Introduce new import surfaces for future code:
  - `aegis.foundation.*`
  - `aegis.engine.*`
  - `aegis.shell.*`
  - `aegis.adapters.*`
- Keep CLI behavior unchanged:
  - `aegis scan`
  - `aegis hunt`
  - `aegis daemon`
  - `aegis worker`
  - `aegis findings`
  - `aegis graph`
  - `aegis skills`
  - `aegis journal`
  - `aegis status`

## Test Plan
- Add import-compat tests proving both old and new namespaces resolve the same public classes/functions.
- Keep `python -m pytest -q tests` passing throughout every phase.
- Add a product-level collection check so repo-wide pytest no longer tries to collect `research/` scripts.
- Add smoke tests for:
  - CLI import and command registration
  - orchestrator creation
  - specialist factory resolution
  - workflow imports
- Acceptance criteria:
  - no runtime behavior changes
  - no CLI changes
  - existing test suite still passes
  - old imports still work
  - new architecture docs/index are enough for a new contributor to locate the primary path in one pass

## Assumptions and Defaults
- Chosen rollout style: **incremental phases**
- Chosen reorg style: **staged physical reorg with compatibility shims**
- Chosen repo scope: **whole repo zones, not product-only**
- Chosen knowledge handling: **keep `wiki/` and `research/` in-repo as a separate knowledge zone**
- This plan does **not** change runtime behavior, data formats, CLI semantics, or persistence layout
- This plan does **not** remove legacy modules yet; it only reclassifies and relocates them behind stable interfaces
