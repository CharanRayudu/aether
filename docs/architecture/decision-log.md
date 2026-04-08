# Decision Log

## Architectural Decisions

### D1. Canonical loop is semantic, not phase-first
AEGIS keeps the seven operational phases, but the core architecture is defined by:

`observe -> model -> hypothesize -> validate -> learn`

### D2. New namespaces are preferred for new code
New code should target:

- `aegis.foundation`
- `aegis.engine`
- `aegis.shell`
- `aegis.adapters`

### D3. Old import paths remain valid
Compatibility facades are intentional and preserved so behavior does not change during the restructure.

### D4. `research/` and `wiki/` stay in-repo
They are treated as knowledge/corpus zones, not product runtime code.

### D5. Pytest collection is product-scoped
Default pytest collection targets `tests/` and avoids `research/`, `wiki/`, and runtime artifact directories.

### D6. Adapters are explicit
Specialists, notifications, and tool-facing helpers are treated as adapters rather than the semantic core.
